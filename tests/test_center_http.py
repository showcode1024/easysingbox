import http.client
import importlib.util
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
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
        status, _, _ = self._req("GET", "/api/admin/overview", headers={"Host": "evil.example"})
        self.assertEqual(status, 400)

        status, _, raw = self._req("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])

        status, _, _ = self._req("POST", "/api/auth/login", {"username": "admin", "password": self.password}, {"Origin": "http://evil.example"})
        self.assertEqual(status, 403)

        status, hdrs, raw = self._req("POST", "/api/auth/login", {"username": "admin", "password": self.password}, {"Origin": self.origin})
        self.assertEqual(status, 200)
        session = json.loads(raw)
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]

        status, _, _ = self._req("POST", "/api/admin/nodes", {"name": "n1"}, {"Cookie": cookie, "Origin": self.origin})
        self.assertEqual(status, 403)

        status, _, raw = self._req("POST", "/api/admin/nodes", {"name": "n1"}, {"Cookie": cookie, "Origin": self.origin, "X-CSRF-Token": session["csrf"]})
        self.assertEqual(status, 201)

        status, _, _ = self._req("GET", "/api/admin/backup", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        actions = [r["action"] for r in self.store.logs()["logs"]]
        self.assertIn("center.backup", actions)

        # Removed v1 endpoints return 404 (checked with admin headers so auth doesn't mask routing).
        admin_hdrs = {"Cookie": cookie, "Origin": self.origin, "X-CSRF-Token": session["csrf"]}
        for path in ("/api/agent/wait", "/api/agent/preflight", "/api/agent/registration", "/api/agent/revoked", "/api/agent/activity"):
            status, _, _ = self._req("POST", path, {}, admin_hdrs)
            self.assertEqual(status, 404, f"{path} should be removed")

    def test_updater_ssrf_cgnat_and_dev_redirect_guard(self):
        self.assertTrue(center._is_disallowed_ip(ipaddress.ip_address("100.64.0.1")))
        self.assertTrue(center._is_disallowed_ip(ipaddress.ip_address("169.254.169.254")))
        self.assertFalse(center._is_disallowed_ip(ipaddress.ip_address("1.1.1.1")))
        with self.assertRaises(ValueError):
            center._check_update_dns("https://100.64.0.10/center-panel.py", dev=True)
        with self.assertRaises(ValueError):
            center.normalize_update_url("http://example.com/center-panel.py", dev=False)

    def test_updater_lock_and_marker(self):
        fake_script = Path(self.dir) / "remote.py"
        bundle_path = ROOT / "center-panel.py"
        self.assertTrue(center.UPDATE_MARKER in bundle_path.read_text(encoding="utf-8"))
        upd = center.Updater(fake_script, "https://example.com/center-panel.py", dev=False)
        upd._lock.acquire()
        try:
            with self.assertRaises(center.APIError) as ctx:
                upd.check()
            self.assertEqual(ctx.exception.status, 409)
        finally:
            upd._lock.release()

    def test_settings_validation_and_templates(self):
        with self.assertRaises(center.APIError) as ctx:
            self.store.save_settings({"clash_template": "proxies:\n  {{proxies}}\n"}, "admin")
        self.assertEqual(ctx.exception.status, 400)
        with self.assertRaises(center.APIError) as ctx:
            self.store.save_settings({"activity_retention_days": 91}, "admin")
        self.assertEqual(ctx.exception.status, 400)
        self.store.save_settings({"activity_retention_days": 14}, "admin")
        self.assertEqual(self.store.settings()["activity_retention_days"], 14)

    def test_bundled_script_matches_center_package(self):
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
