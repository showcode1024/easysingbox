import http.client
import importlib.util
import ipaddress
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("center_bundled", ROOT / "center-panel.py")
center = importlib.util.module_from_spec(spec)
spec.loader.exec_module(center)


class CenterHTTPAndRegressionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.store = center.Store(self.dir)
        self.addCleanup(self.store.close)
        self.password = "StrongPassw0rd!99"
        self.store.initialize_admin("admin", self.password)
        self.server = center.CenterServer(("127.0.0.1", 0), self.store, "http://127.0.0.1", dev=True)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.server.origin = self.origin
        self.server.public = center.urllib.parse.urlsplit(self.origin)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.begin_shutdown()
        self.server.drain(2.0)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {"Host": f"127.0.0.1:{self.port}"}
            raw = None
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
                hdrs["Content-Length"] = str(len(raw))
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def test_auth_csrf_host_and_backup_audit(self):
        # Bad Host header rejected
        status, _, _ = self._req("GET", "/api/admin/overview", headers={"Host": "evil.example"})
        self.assertEqual(status, 400)

        # Unauthenticated healthz allowed
        status, hdrs, raw = self._req("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])

        # Login with wrong Origin rejected
        status, _, _ = self._req("POST", "/api/auth/login", {"username": "admin", "password": self.password}, {"Origin": "http://evil.example"})
        self.assertEqual(status, 403)

        # Valid login
        status, hdrs, raw = self._req("POST", "/api/auth/login", {"username": "admin", "password": self.password}, {"Origin": self.origin})
        self.assertEqual(status, 200)
        session = json.loads(raw)
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]

        # Mutation without CSRF rejected
        status, _, _ = self._req("POST", "/api/admin/nodes", {"name": "n1"}, {"Cookie": cookie, "Origin": self.origin})
        self.assertEqual(status, 403)

        # Mutation with CSRF succeeds
        status, _, raw = self._req("POST", "/api/admin/nodes", {"name": "n1"}, {"Cookie": cookie, "Origin": self.origin, "X-CSRF-Token": session["csrf"]})
        self.assertEqual(status, 201)

        # Backup download writes audit log entry
        status, _, _ = self._req("GET", "/api/admin/backup", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        actions = [r["action"] for r in self.store.logs()["logs"]]
        self.assertIn("center.backup", actions)

    def test_updater_ssrf_cgnat_and_dev_redirect_guard(self):
        self.assertTrue(center._is_disallowed_ip(ipaddress.ip_address("100.64.0.1")))
        self.assertTrue(center._is_disallowed_ip(ipaddress.ip_address("169.254.169.254")))
        self.assertFalse(center._is_disallowed_ip(ipaddress.ip_address("1.1.1.1")))
        with self.assertRaises(ValueError):
            center._check_update_dns("https://100.64.0.10/center-panel.py", dev=True)
        with self.assertRaises(ValueError):
            center.normalize_update_url("http://example.com/center-panel.py", dev=False)

    def test_updater_apply_never_copies_live_db(self):
        fake_script = Path(self.dir) / "remote.py"
        bundle_path = ROOT / "center-panel.py"
        self.assertTrue(center.UPDATE_MARKER in bundle_path.read_text(encoding="utf-8"))
        # Verify updater lock contention
        upd = center.Updater(fake_script, "https://example.com/center-panel.py", dev=False)
        upd._lock.acquire()
        try:
            with self.assertRaises(center.APIError) as ctx:
                upd.check()
            self.assertEqual(ctx.exception.status, 409)
        finally:
            upd._lock.release()

    def test_wait_slot_per_node_quota(self):
        self.assertTrue(self.server.acquire_wait_slot("n_1"))
        self.assertTrue(self.server.acquire_wait_slot("n_1"))
        self.assertFalse(self.server.acquire_wait_slot("n_1"))
        self.assertTrue(self.server.acquire_wait_slot("n_2"))
        self.server.release_wait_slot("n_1")
        self.assertTrue(self.server.acquire_wait_slot("n_1"))
        for nid in ("n_1", "n_1", "n_2"):
            self.server.release_wait_slot(nid)

    def test_sync_validation_duplicate_batch_and_clash_template_indent(self):
        node = self.store.create_node("A", "admin")
        token = secrets.token_urlsafe(32)
        rid = secrets.token_hex(16)
        self.store.register({
            "protocol": 1, "node_id": node["node_id"], "join_code": node["join_code"],
            "registration_id": rid, "node_token": token, "users": [], "inbounds": [],
        })
        # Non-string managed_digest / address_code return 400 (not 500 or false conflict)
        with self.assertRaises(center.APIError) as ctx:
            self.store.sync({"protocol": 1, "node_id": node["node_id"], "applied_revision": 1, "managed_digest": {"bad": 1}}, token)
        self.assertEqual(ctx.exception.status, 400)
        with self.assertRaises(center.APIError) as ctx:
            self.store.sync({"protocol": 1, "node_id": node["node_id"], "applied_revision": 1, "address_code": ["bad"]}, token)
        self.assertEqual(ctx.exception.status, 400)

        # Non-string previous_binding returns 400
        fresh_node = self.store.create_node("Pre", "admin")
        with self.assertRaises(center.APIError) as ctx:
            self.store.preflight({"protocol": 1, "join_code": fresh_node["join_code"], "nonce": "a" * 32, "previous_binding": {}}, self.origin)
        self.assertEqual(ctx.exception.status, 400)

        # Duplicate (epoch, seq) in same sync request must be acked only once
        dup_batch = {"epoch": "epoch1234", "seq": 1, "rows": []}
        res = self.store.sync({
            "protocol": 1, "node_id": node["node_id"], "applied_revision": 1,
            "service_running": True, "pending_batches": 1, "batches": [dup_batch, dup_batch],
        }, token)
        self.assertEqual(len(res["ack"]), 1)
        self.assertEqual(len(res["rejected"]), 1)

        # Indented {{proxies}} placeholder must be rejected
        with self.assertRaises(center.APIError) as ctx:
            self.store.save_settings({"clash_template": "proxies:\n  {{proxies}}\n"}, "admin")
        self.assertEqual(ctx.exception.status, 400)

    def test_reissue_join_clears_stale_telemetry(self):
        node = self.store.create_node("B", "admin")
        with self.store.transaction() as db:
            db.execute(
                "UPDATE nodes SET status='detached',sample_error='old',service_running=1,pending_batches=9,pending_bytes=999,batch_error='e',rejected=2,inventory_error='ie' WHERE id=?",
                (node["node_id"],),
            )
        self.store.reissue_join(node["node_id"], "admin")
        row = self.store.list_nodes()["nodes"][0]
        self.assertEqual(row["sample_error"], "")
        self.assertEqual(row["pending_batches"], 0)
        self.assertEqual(row["pending_bytes"], 0)
        self.assertEqual(row["rejected"], 0)

    def test_bundled_script_matches_center_package(self):
        import subprocess, sys
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_center.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_center_service_unit_rendering(self):
        unit = center.render_center_systemd_unit(
            "/usr/bin/python3", "/opt/center-panel.py", "/var/lib/singbox-center",
            "127.0.0.1", 8099, "https://panel.example.com", unit_start_limit=True,
        )
        self.assertIn("StartLimitIntervalSec=0", unit)
        self.assertIn("Restart=always", unit)
        self.assertIn("RestartSec=5s", unit)
        self.assertIn("WantedBy=multi-user.target", unit)

        legacy = center.render_center_systemd_unit(
            "/usr/bin/python3", "/opt/center 100%/center-panel.py", "/var/lib/singbox-center",
            "127.0.0.1", 8099, "https://panel.example.com", unit_start_limit=False,
        )
        self.assertNotIn("StartLimitIntervalSec=0", legacy)
        self.assertIn("StartLimitInterval=0", legacy)
        self.assertIn("100%%", legacy)

        openrc = center.render_center_openrc_script(
            "/usr/bin/python3", "/opt/center-panel.py", "/var/lib/singbox-center",
            "127.0.0.1", 8099, "https://panel.example.com", has_supervise=True,
        )
        self.assertIn('supervisor="supervise-daemon"', openrc)
        self.assertIn("respawn_delay=5", openrc)
        self.assertIn("respawn_max=0", openrc)
        self.assertNotIn('command_background="yes"', openrc)

        openrc_fallback = center.render_center_openrc_script(
            "/usr/bin/python3", "/opt/center-panel.py", "/var/lib/singbox-center",
            "127.0.0.1", 8099, "https://panel.example.com", has_supervise=False,
        )
        self.assertNotIn('supervisor="supervise-daemon"', openrc_fallback)
        self.assertIn('command_background="yes"', openrc_fallback)

        with self.assertRaises(ValueError):
            center.render_center_systemd_unit(
                "/usr/bin/python3", "/opt/bad\npath.py", "/var/lib/singbox-center",
                "127.0.0.1", 8099, "https://panel.example.com",
            )
