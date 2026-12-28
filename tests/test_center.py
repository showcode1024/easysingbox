import datetime as dt
import importlib.util
import json
from pathlib import Path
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

    def today(self):
        tz = dt.timezone(dt.timedelta(minutes=480))
        return dt.datetime.now(tz).strftime("%Y-%m-%d")

    def join_node(self, name="A", users=None, import_local=True):
        created = self.store.create_node(name, "admin")
        resp = self.store.join({
            "protocol": 2,
            "join_code": created["join_code"],
            "hostname": f"host-{name}",
            "agent_version": "0.2.0",
            "inbounds": fixture["inbounds"],
            "import_local_users": import_local,
            "users": fixture["users"] if users is None else users,
        })
        return resp

    def sync_node(self, joined, rev=0, **kw):
        return self.store.sync(
            dict(
                protocol=2,
                node_id=joined["node_id"],
                agent_version="0.2.0",
                applied_revision=rev,
                service_running=True,
                **kw,
            ),
            joined["node_token"],
        )

    def test_join_import_skip_and_rejoin(self):
        a = self.join_node("A")
        self.assertEqual(a["imported_count"], 1)
        self.assertEqual(a["skipped"], [])
        self.assertEqual(len(self.store.list_users()["users"]), 1)

        # Second node importing same user name + different UUID skips conflict cleanly.
        conflict_user = dict(fixture["users"][0], uuid=str(center.uuid.uuid4()))
        b = self.join_node("B", users=[conflict_user], import_local=True)
        self.assertEqual(b["imported_count"], 0)
        self.assertEqual(len(b["skipped"]), 1)
        self.assertEqual(len(self.store.list_users()["users"]), 1)

        # Second node importing same user name + same UUID reuses and binds user.
        c = self.join_node("C", users=fixture["users"], import_local=True)
        self.assertEqual(c["imported_count"], 1)
        self.assertEqual(c["skipped"], [])
        uid = self.store.list_users()["users"][0]["id"]
        self.assertIn(c["node_id"], self.store.user_detail(uid)["node_ids"])

        # Reissuing join code for active node replaces old token (old token returns 401).
        rejoin_code = self.store.reissue_join(a["node_id"], "admin")
        a2 = self.store.join({
            "protocol": 2,
            "join_code": rejoin_code["join_code"],
            "hostname": "host-A2",
            "agent_version": "0.2.1",
            "inbounds": fixture["inbounds"],
            "import_local_users": False,
        })
        self.assertNotEqual(a["node_token"], a2["node_token"])
        with self.assertRaises(center.APIError) as exc:
            self.sync_node(a, 1)
        self.assertEqual(exc.exception.status, 401)
        self.assertEqual(self.sync_node(a2, 0)["node_id"], a["node_id"])

    def test_sync_idempotent_report_quota_and_cross_month(self):
        a = self.join_node("A")
        uid = self.store.list_users()["users"][0]["id"]
        self.store.save_user({"quota_bytes": 10 * G, "quota_period": "monthly"}, "admin", uid)

        r1 = self.sync_node(a, 0)
        rev1 = r1["revision"]
        self.assertEqual(len(r1["users"]), 1)

        today = self.today()
        # Same report_id submitted twice counts only once.
        delta = [{"date": today, "user_id": uid, "up": 6 * G, "down": 4 * G}]
        deleted_uid = "u_" + "f" * 32
        delta_with_deleted = delta + [{"date": today, "user_id": deleted_uid, "up": 123, "down": 456}]
        for _ in range(2):
            r2 = self.sync_node(a, rev1, report_id="rep-1", traffic_delta=delta_with_deleted)
        self.assertEqual(self.store.list_users()["users"][0]["quota_used"], 10 * G)
        self.assertTrue(self.store.list_users()["users"][0]["quota_blocked"])
        # desired_hash auto-bumps revision and excludes over-quota user.
        self.assertGreater(r2["revision"], rev1)
        self.assertEqual(r2["users"], [])

        # Move traffic to previous month -> user automatically re-enabled & revision bumped.
        prev_month = (dt.date.fromisoformat(today).replace(day=1) - dt.timedelta(days=1)).isoformat()
        with self.store.transaction() as db:
            db.execute("UPDATE traffic_daily SET date=?", (prev_month,))
        r3 = self.sync_node(a, r2["revision"])
        self.assertGreater(r3["revision"], r2["revision"])
        self.assertEqual(len(r3["users"]), 1)

        # Same state synced again does not bump revision.
        r4 = self.sync_node(a, r3["revision"])
        self.assertEqual(r4["revision"], r3["revision"])

    def test_activity_top_domains_sources_and_filtering(self):
        a = self.join_node("A")
        uid = self.store.list_users()["users"][0]["id"]
        today = self.today()
        self.sync_node(
            a,
            1,
            report_id="act-1",
            domain_counts=[
                {"date": today, "user_id": uid, "value": "www.google.com", "count": 10},
                {"date": today, "user_id": uid, "value": "github.com", "count": 4},
            ],
            source_counts=[
                {"date": today, "user_id": uid, "value": "203.0.113.5", "count": 14},
            ],
        )
        res = self.store.activity({"user_id": [uid], "node_id": [a["node_id"]], "days": ["7"], "q": ["google"]})
        self.assertEqual(res["summary"]["domain_hits"], 10)
        self.assertEqual(res["summary"]["unique_domains"], 1)
        self.assertEqual(res["summary"]["unique_ips"], 1)
        self.assertEqual(res["domains"], [{"name": "www.google.com", "count": 10}])
        self.assertEqual(res["sources"], [{"name": "203.0.113.5", "count": 14}])

        # Maintain respects activity_retention_days and traffic retention.
        self.store.save_settings({"activity_retention_days": 5}, "admin")
        old_day = (dt.date.fromisoformat(today) - dt.timedelta(days=10)).isoformat()
        with self.store.transaction() as db:
            db.execute("UPDATE activity_daily SET date=?", (old_day,))
        self.store.maintain(force=True)
        res_after = self.store.activity({"days": ["7"]})
        self.assertEqual(res_after["summary"]["domain_hits"], 0)

    def test_node_status_lifecycle_and_subscriptions(self):
        created = self.store.create_node("Edge", "admin")
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "unjoined")
        self.assertEqual(self.store.overview()["pending_nodes"], 1)

        joined = self.store.join({
            "protocol": 2,
            "join_code": created["join_code"],
            "hostname": "edge-01",
            "agent_version": "0.2.0",
            "inbounds": fixture["inbounds"],
            "import_local_users": True,
            "users": fixture["users"],
        })
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "active")
        self.assertEqual(self.store.overview()["pending_nodes"], 0)
        self.assertEqual(self.store.overview()["online_nodes"], 1)

        uid = self.store.list_users()["users"][0]["id"]
        sub = self.store.subscription_info(uid)
        self.assertEqual(sub["nodes_count"], 3)
        clash_body, _, _ = self.store.subscription(sub["url"].split("/")[-1], "clash")
        self.assertIn(b"snell", clash_body)

        self.store.revoke_node(joined["node_id"], "admin")
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "detached")
        with self.assertRaises(center.APIError) as exc:
            self.sync_node(joined, 1)
        self.assertEqual(exc.exception.status, 401)

        self.store.delete_node(joined["node_id"], "admin")
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "deleted")
        self.store.restore_node(joined["node_id"], "admin")
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "detached")

        # Global uniqueness rejects duplicate SS-2022/Snell/UUID on new user.
        dup_ss = fixture["users"][0]["ss2022_pass"]
        with self.assertRaises(center.APIError) as exc:
            self.store.save_user({"name": "other", "ss2022_pass": dup_ss}, "admin")
        self.assertEqual(exc.exception.status, 409)

        # Deleting user cascades assignments, traffic, activity.
        today = self.today()
        with self.store.transaction() as db:
            db.execute("INSERT INTO traffic_daily VALUES(?,?,?,?,?)", (today, joined["node_id"], uid, 10, 20))
            db.execute("INSERT INTO activity_daily VALUES(?,?,?,?,?,?)", (today, joined["node_id"], uid, "domain", "a.com", 1))
        self.store.delete_user(uid, "admin")
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM traffic_daily").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM activity_daily").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM assignments").fetchone()[0], 0)
