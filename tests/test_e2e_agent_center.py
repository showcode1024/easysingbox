"""End-to-end integration test: real singbox-plus binary <-> real center-panel.py."""
from __future__ import annotations

import datetime as dt
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
G = 1 << 30


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class E2EAgentCenterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        exe_name = "singbox-plus.exe" if os.name == "nt" else "singbox-plus"
        cls.bin_path = Path(cls.tmp.name) / exe_name
        env = dict(os.environ, CGO_ENABLED="0")
        proc = subprocess.run(
            ["go", "build", "-o", str(cls.bin_path), "./cmd/singbox-plus"],
            cwd=str(ROOT / "singbox-plus"),
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"go build failed: {proc.stderr}")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.workdir = Path(td.name)
        self.data_dir = self.workdir / "center-data"
        self.node_root = self.workdir / "node-root"
        self.node_root.mkdir(parents=True)
        self.port = free_port()
        self.origin = f"http://127.0.0.1:{self.port}"
        self.password = "E2EStrongPass!2026"

        init_env = dict(os.environ, ADMIN_PASSWORD=self.password)
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "center-panel.py"),
                "--data-dir", str(self.data_dir),
                "--host", "127.0.0.1",
                "--port", str(self.port),
                "--origin", self.origin,
                "--dev",
                "--init-admin", "admin",
            ],
            env=init_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        self.server_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "center-panel.py"),
                "--data-dir", str(self.data_dir),
                "--host", "127.0.0.1",
                "--port", str(self.port),
                "--origin", self.origin,
                "--dev",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self._stop_server)

        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                status, _, _ = self._http("GET", "/healthz")
                if status == 200:
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("center-panel.py did not become ready")

        # Seed node local state.db.
        state_file = self.node_root / "etc" / "sing-box" / "state.db"
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps({
                "server_ip": "203.0.113.10",
                "ip_version": "ipv4",
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "private_key": "priv",
                "public_key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
                "short_id": "aabb",
                "reality_sni": "www.example.com",
                "tuic_sni": "www.example.com",
                "tuic_pass": "password01",
                "ss2022_pass": "iE4r2V8mKp1sQ9xLw7tZnA==",
                "snell_psk": "fe9b60649f5a77ef455895c205f5858d",
                "nodes": [
                    {"type": "vless-direct", "name": "V1", "tag": "v1", "port": 20001},
                ],
                "users": [
                    {
                        "name": "myself",
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                        "tuic_pass": "password01",
                        "ss2022_pass": "TKNvIY1ASXkj1+pGGEDCJg==",
                        "snell_userkey": "5e5f889d423e4eb4507717a5e0d4face",
                        "enabled": True,
                    },
                ],
            }),
            encoding="utf-8",
        )
        self.state_file = state_file
        self.agent_cfg = self.node_root / "etc" / "singbox-agent" / "config.json"
        self.agent_state = self.node_root / "var" / "lib" / "singbox-agent" / "state.json"

    def _stop_server(self):
        if self.server_proc.poll() is None:
            self.server_proc.terminate()
            try:
                self.server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.server_proc.kill()
        if self.server_proc.stderr:
            self.server_proc.stderr.close()

    def _http(self, method: str, path: str, body=None, headers=None):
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
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def _agent_env(self):
        return dict(os.environ, TEST_ROOT=str(self.node_root))

    def test_full_agent_center_lifecycle(self):
        # 1. Admin logs in and creates node.
        st, hdrs, raw = self._http("POST", "/api/auth/login", {"username": "admin", "password": self.password}, {"Origin": self.origin})
        self.assertEqual(st, 200)
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]
        csrf = json.loads(raw)["csrf"]
        admin_hdrs = {"Cookie": cookie, "Origin": self.origin, "X-CSRF-Token": csrf}

        st, _, raw = self._http("POST", "/api/admin/nodes", {"name": "E2E Node"}, admin_hdrs)
        self.assertEqual(st, 201)
        node_info = json.loads(raw)
        node_id = node_info["node_id"]

        # 2. Real singbox-plus binary runs agent join --allow-loopback-http --code-stdin --import-local.
        join_proc = subprocess.run(
            [
                str(self.bin_path), "agent",
                "--config", str(self.agent_cfg),
                "--allow-loopback-http",
                "join", "--url", self.origin, "--code-stdin", "--import-local",
            ],
            input=node_info["join_code"] + "\n",
            env=self._agent_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(join_proc.returncode, 0, join_proc.stderr)
        join_out = json.loads(join_proc.stdout)
        self.assertTrue(join_out["ok"])
        self.assertEqual(join_out["imported_count"], 1)

        # Retrieve issued node_token and imported user_id.
        cfg_data = json.loads(self.agent_cfg.read_text(encoding="utf-8"))
        token = cfg_data["node_token"]
        st, _, raw = self._http("GET", "/api/admin/users", headers={"Cookie": cookie})
        self.assertEqual(st, 200)
        users = json.loads(raw)["users"]
        self.assertEqual(len(users), 1)
        uid = users[0]["id"]

        # 3. Duplicate report_id must not double-count traffic, and activity aggregates domain & source IP.
        today = dt.datetime.now(dt.timezone(dt.timedelta(minutes=480))).strftime("%Y-%m-%d")
        sync_body = {
            "protocol": 2,
            "node_id": node_id,
            "agent_version": "0.2.0",
            "applied_revision": 1,
            "service_running": True,
            "report_id": "e2e-rep-001",
            "traffic_delta": [{"date": today, "user_id": uid, "up": 1000, "down": 2000}],
            "domain_counts": [{"date": today, "user_id": uid, "value": "www.example.com", "count": 7}],
            "source_counts": [{"date": today, "user_id": uid, "value": "203.0.113.5", "count": 7}],
        }
        bearer = {"Authorization": f"Bearer {token}"}
        for _ in range(2):
            st, _, raw = self._http("POST", "/api/agent/sync", sync_body, bearer)
            self.assertEqual(st, 200, raw.decode("utf-8", "replace"))
        resp1 = json.loads(raw)
        rev1 = resp1["revision"]

        st, _, raw = self._http("GET", "/api/admin/users", headers={"Cookie": cookie})
        u = json.loads(raw)["users"][0]
        self.assertEqual(u["total"], 3000)

        st, _, raw = self._http("GET", f"/api/admin/activity?user_id={uid}&days=7", headers={"Cookie": cookie})
        self.assertEqual(st, 200)
        act = json.loads(raw)
        self.assertEqual(act["domains"], [{"name": "www.example.com", "count": 7}])
        self.assertEqual(act["sources"], [{"name": "203.0.113.5", "count": 7}])

        # 4. Adding a user / disabling / over-quota auto-increments revision via desired_hash.
        st, _, raw = self._http("POST", "/api/admin/users", {"name": "bob", "node_ids": [node_id]}, admin_hdrs)
        self.assertEqual(st, 201)
        st, _, raw = self._http("POST", "/api/agent/sync", {"protocol": 2, "node_id": node_id, "agent_version": "0.2.0", "applied_revision": rev1, "service_running": True}, bearer)
        self.assertEqual(st, 200)
        resp2 = json.loads(raw)
        self.assertGreater(resp2["revision"], rev1)
        self.assertEqual(len(resp2["users"]), 2)

        # Disable bob -> revision increments again and only myself remains.
        bob_id = [x["id"] for x in resp2["users"] if x["name"] == "bob"][0]
        st, _, _ = self._http("POST", f"/api/admin/users/{bob_id}", {"enabled": False}, admin_hdrs)
        self.assertEqual(st, 200)
        st, _, raw = self._http("POST", "/api/agent/sync", {"protocol": 2, "node_id": node_id, "agent_version": "0.2.0", "applied_revision": resp2["revision"], "service_running": True}, bearer)
        self.assertEqual(st, 200)
        resp3 = json.loads(raw)
        self.assertGreater(resp3["revision"], resp2["revision"])
        self.assertEqual([x["name"] for x in resp3["users"]], ["myself"])

        # Over-quota myself -> excluded and revision increments again.
        st, _, _ = self._http("POST", f"/api/admin/users/{uid}", {"quota_bytes": 2500, "quota_period": "monthly"}, admin_hdrs)
        self.assertEqual(st, 200)
        st, _, raw = self._http("POST", "/api/agent/sync", {"protocol": 2, "node_id": node_id, "agent_version": "0.2.0", "applied_revision": resp3["revision"], "service_running": True}, bearer)
        self.assertEqual(st, 200)
        resp4 = json.loads(raw)
        self.assertGreater(resp4["revision"], resp3["revision"])
        self.assertEqual(resp4["users"], [])

        # 5. Revoke node in center -> real singbox-plus sync-once receives 401 and detaches cleanly.
        # Mark local state.db as managed to verify management field is stripped.
        st_obj = json.loads(self.state_file.read_text(encoding="utf-8"))
        st_obj["management"] = {"mode": "managed", "node_id": node_id, "revision": resp4["revision"]}
        self.state_file.write_text(json.dumps(st_obj), encoding="utf-8")

        st, _, _ = self._http("POST", f"/api/admin/nodes/{node_id}/revoke", {}, admin_hdrs)
        self.assertEqual(st, 200)

        sync_proc = subprocess.run(
            [str(self.bin_path), "agent", "--config", str(self.agent_cfg), "--allow-loopback-http", "sync-once"],
            env=self._agent_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(sync_proc.returncode, 0, sync_proc.stderr)
        self.assertTrue(json.loads(sync_proc.stdout).get("detached"))
        self.assertFalse(self.agent_cfg.exists())
        after_state = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.assertNotIn("management", after_state)


if __name__ == "__main__":
    unittest.main()
