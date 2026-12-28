import importlib.util
import json
from pathlib import Path
import secrets
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("center", ROOT / "center-panel.py")
center = importlib.util.module_from_spec(spec)
spec.loader.exec_module(center)
fixture = json.loads((ROOT / "tests/fixtures/contract.json").read_text())
G = 1 << 30


class CenterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name
        self.store = center.Store(self.path)
        self.addCleanup(lambda: self.store.close())

    def request(self, name="A", users=None):
        code = self.store.create_node(name, "admin")
        return dict(fixture, protocol=1, node_id=code["node_id"], join_code=code["join_code"],
                    registration_id=secrets.token_hex(16), node_token=secrets.token_urlsafe(),
                    users=fixture["users"] if users is None else users)

    def sync(self, req, rev=0, **kw):
        return self.store.sync(dict(protocol=1, node_id=req["node_id"], applied_revision=rev,
                                    service_running=True, **kw), req["node_token"])

    def join(self, name, users=None):
        req = self.request(name, users)
        self.store.register(req)
        desired = self.sync(req)["desired"]
        self.sync(req, desired["revision"])
        return req

    def batch(self, uid, amount=1, seq=1):
        return dict(fixture["ack"], seq=seq, rows=[dict(user_id=uid, ts=center.now(), up=amount, down=0)])

    def test_history_quota_migration(self):
        a, b = self.join("A"), self.join("B")
        uid = self.store.list_users()["users"][0]["id"]
        self.store.save_user({"quota_bytes": 10*G}, "admin", uid)
        for req, amount in ((a, 8*G), (b, 3*G)):
            for _ in range(2):
                res = self.sync(req, 1, pending_batches=1, batches=[self.batch(uid, amount)])
                self.assertEqual(res["ack"], [fixture["ack"]])
        self.store.detach(a, a["node_token"])
        self.store.delete_node(a["node_id"], "admin")
        with self.store.transaction() as db:
            db.execute("UPDATE meta SET value='1' WHERE key='schema_version'")
        for _ in range(2):
            self.store.close()
            self.store = center.Store(self.path)
            user = self.store.list_users()["users"][0]
            self.assertEqual(user["quota_used"], 11*G)
            self.assertTrue(user["quota_blocked"])
            self.assertEqual(self.store.user_detail(uid)["node_ids"], [b["node_id"]])
            self.assertFalse(self.sync(b)["desired"]["users"][0]["enabled"])
            self.assertFalse(any(n["pending_batches"] for n in self.store.list_nodes()["nodes"]))
        self.assertEqual(len(list(Path(self.path).glob("before-migration-*"))), 1)
        self.store.save_user({"reset_credentials": True}, "admin", uid)
        self.store.restore_node(a["node_id"], "admin")
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM batches").fetchone()[0], 2)
            with self.assertRaises(center.APIError) as exc:
                self.store._authenticated_node(db, a["node_id"], a["node_token"])
            self.assertIn(exc.exception.code, fixture["revoked"])
            self.assertEqual(exc.exception.detail["registration_id"], a["registration_id"])

    def test_conflict_and_first_confirmation(self):
        req = self.request()
        uid = self.store.register(req)["imported"][0]["id"]
        with self.store.connect() as db:
            self.assertFalse(self.store._subscription_nodes(db, self.store.user_detail(uid))[0])
        self.assertEqual(len(self.store.list_nodes()["nodes"][0]["inbounds"]), 4)
        self.sync(req, 1)
        with self.store.connect() as db:
            proxies, links, missing = self.store._subscription_nodes(db, self.store.user_detail(uid))
            self.assertEqual(len(proxies), 3)
            self.assertTrue(any(p["type"] == "ss" and ":" in p["password"] for p in proxies))
            self.assertTrue(any(p["type"] == "snell" and p["userkey"] == "5e5f889d423e4eb4507717a5e0d4face" for p in proxies))
            self.assertTrue(any(l.startswith("ss://2022-blake3-aes-128-gcm:") and "%3A" in l for l in links))
            self.assertTrue(any(l.startswith("snell://") and "userkey=5e5f889d423e4eb4507717a5e0d4face" in l for l in links))
            self.assertEqual(len(missing), 1)
        for fields in (dict(tuic_pass="different"), dict(uuid=str(center.uuid.uuid4()))):
            other = self.request("B", [dict(req["users"][0], **fields)])
            with self.assertRaisesRegex(center.APIError, "密码"):
                self.store.register(other)
            self.assertEqual(self.store.user_detail(uid)["tuic_pass"], "password01")
            self.assertEqual(len(self.store.list_users()["users"]), 1)
        for fields in (dict(ss2022_pass="AQEBAQEBAQEBAQEBAQEBAQ=="), dict(snell_userkey="other_snell_key_01")):
            other = self.request("C", [dict(req["users"][0], **fields)])
            with self.assertRaisesRegex(center.APIError, "SS-2022 或 Snell"):
                self.store.register(other)

    def test_assignment_delta(self):
        nodes = [self.join("A"), self.join("B"), self.join("C", [])]
        uid = self.store.list_users()["users"][0]["id"]
        self.store.save_user({"node_ids": [r["node_id"] for r in nodes]}, "admin", uid)
        self.assertEqual([self.sync(n, 1)["desired"] is not None for n in nodes], [False, False, True])
        self.store.save_user({"name": "renamed"}, "admin", uid)
        self.assertTrue(all(self.sync(n, 1)["desired"]["users"][0]["id"] == uid for n in nodes))
    def test_register_replay_conflict_choices_and_rebind(self):
        req = self.request()
        self.assertEqual(self.store.preflight(req)["conflicts"], [])
        first = self.store.register(req)
        changed = dict(req, hostname="new", agent_version="2.0", inbounds=[])
        self.assertEqual(self.store.register(changed)["imported"], first["imported"])
        self.assertTrue(self.store.registration_result(changed)["registered"])
        with self.assertRaises(center.APIError):
            self.store.register(dict(req, node_token=secrets.token_urlsafe()))
        self.sync(req, 1)
        other = self.request("B", [dict(req["users"][0], tuic_pass="newpass")])
        self.assertEqual(self.store.preflight(other)["conflicts"][0]["name"], "myself")
        self.assertEqual(self.store.register(dict(other, choices={"myself": "center"}))["imported"], first["imported"])
        self.store.detach(req, req["node_token"])
        code = self.store.reissue_join(req["node_id"], "admin")
        new = dict(req, join_code=code["join_code"], node_token=secrets.token_urlsafe(), registration_id=secrets.token_hex())
        self.assertEqual(self.store.register(new)["revision"], 2)
        with self.assertRaises(center.APIError) as revoked:
            self.sync(req, 1)
        self.assertEqual(revoked.exception.detail["registration_id"], req["registration_id"])
        user = dict(req["users"][0], uuid=str(center.uuid.uuid4()))
        third = self.request("C", [user])
        resp = self.store.register(dict(third, choices={"myself": "rename:independent"}))
        self.assertEqual(self.store.user_detail(resp["imported"][0]["id"])["uuid"], user["uuid"])

    def test_atomic_batch_and_revision_conflict(self):
        req = self.join("A")
        uid = self.store.list_users()["users"][0]["id"]
        first = self.batch(uid)
        self.sync(req, 1, batches=[first])
        diff, unknown, normal = self.batch(uid, 99), self.batch(uid, 100, 2), self.batch(uid, 8, 3)
        unknown["rows"].append(dict(unknown["rows"][0], user_id="u_" + "a"*32))
        result = self.sync(req, 5, batches=[diff, unknown, normal])
        self.assertEqual([k["seq"] for k in result["ack"]], [3])
        self.assertEqual([k["seq"] for k in result["rejected"]], [1, 2])
        self.assertEqual(result["code"], "revision_conflict")
        self.assertIsNone(result["desired"])
        self.assertEqual(self.store.list_users()["users"][0]["total"], 9)
        self.assertEqual(self.store.resolve_conflict(req["node_id"], "admin")["revision"], 6)
        self.assertEqual(self.sync(req, 5)["desired"]["revision"], 6)
        result = self.sync(req, 6, managed_digest="bad")
        self.assertTrue(result["conflict"])
        self.store.delete_user(uid, "admin")
        self.assertEqual(self.sync(req, 6, batches=[self.batch(uid, 12, 4)])["ack"][0]["seq"], 4)
        self.assertFalse(self.store.list_users()["users"])

    def test_cancel_prevents_late_commit(self):
        req = self.request()
        self.assertFalse(self.store.registration_result(dict(req, cancel=True))["registered"])
        with self.assertRaisesRegex(center.APIError, "取消"):
            self.store.register(req)
        self.assertFalse(self.store.list_users()["users"])
    def test_targeted_subscription_and_receipt_index(self):
        self.join("subscription")
        uid = self.store.list_users()["users"][0]["id"]
        self.store.save_user(dict(name="another"), "admin")
        with self.store.connect() as db:
            self.assertEqual(list(self.store._quota_values(db, uid=uid)), [uid])
            tokens = self.store._policy_readonly(db, uid)
            plan = db.execute("EXPLAIN QUERY PLAN SELECT 1 FROM activity_receipts WHERE user_id=?", (uid,)).fetchone()
            self.assertIn("activity_receipts_user", plan[3])
        self.assertEqual(len(self.store.list_subscriptions()["subscriptions"]), 2)
        self.assertTrue(self.store.subscription(tokens["subscription_token"], "clash")[0])

    def test_change_address_one_use(self):
        req = self.join("new address")
        new = self.store.reissue_join(req["node_id"], "admin")
        challenge = dict(protocol=1, join_code=new["join_code"], nonce="a"*32)
        first = self.store.preflight(challenge, "https://new.example")
        second = self.store.preflight(challenge, "https://other.example")
        self.assertNotEqual(first["proof"], second["proof"])
        self.assertTrue(self.sync(req, 1, address_code=new["join_code"])["address_confirmed"])
        with self.assertRaises(center.APIError):
            self.store.preflight(challenge)
