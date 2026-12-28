#!/usr/bin/env python3
# SINGBOX_CENTER_STDLIB_V1
# AUTO-GENERATED FROM center/ BY scripts/build_center.py — DO NOT EDIT DIRECTLY.

# === center/constants.py ===
"""Center Panel：Python 标准库单文件网页中控服务，供本机 Nginx 反向代理。

首次初始化：python3 center-panel.py --init-admin admin
运行：python3 center-panel.py
默认 HTTP 127.0.0.1:8099，对外 https://panel.eulmo.com。
数据库、凭据和会话位于 --data-dir 指定的目录；不要公开该目录。
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import getpass
import hashlib
import hmac
import http.cookies
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

VERSION = "2026.12.28.2"
DEFAULT_UPDATE_URL = "https://raw.githubusercontent.com/showcode1024/singbox-auto/main/center-panel.py"
MAX_UPDATE_BYTES = 8 * 1024 * 1024
UPDATE_MARKER = "# SINGBOX_CENTER_STDLIB_V1"
VERSION_RE = re.compile(r'^VERSION\s*=\s*"([^"\r\n]{1,64})"\s*$', re.MULTILINE)
PROTOCOL = 2
MAX_BODY = 2 * 1024 * 1024
MAX_BYTES = (1 << 63) - 1
TRAFFIC_RETENTION_DAYS = 180
DEFAULT_ACTIVITY_RETENTION_DAYS = 30
ONLINE_SECONDS = 150
MAX_CHART_DAYS = 90
PASSWORD_ITERATIONS = 600_000
SESSION_SECONDS = 8 * 3600
NODE_RE = re.compile(r"n_[0-9a-f]{32}\Z")
USER_RE = re.compile(r"u_[0-9a-f]{32}\Z")
NAME_RE = re.compile(r"[A-Za-z0-9]{1,32}\Z")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
PASS_RE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
SS2022_METHOD = "2022-blake3-aes-128-gcm"
SS2022_PASS_RE = re.compile(r"[A-Za-z0-9+/]{21}[AQgw]==\Z")
SNELL_USERKEY_RE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
SNELL_VERSION = 6
SNELL_MODES = ("default",)
PROTOCOL_SPECS = {
    "vless": {"cred_field": "uuid", "label": "VLESS"},
    "tuic": {"cred_field": "tuic_pass", "label": "TUIC v5"},
    "ss2022": {"cred_field": "ss2022_pass", "label": "SS-2022"},
    "snell": {"cred_field": "snell_userkey", "label": "Snell v6"},
}
USER_CRED_FIELDS = ("uuid", "tuic_pass", "ss2022_pass", "snell_userkey")
COOKIE_NAME = "center_session"
LOG = logging.getLogger("center-panel")
DEFAULT_NODE_NAME_TEMPLATE = "{{server}} · {{inbound}}"
DEFAULT_CLASH_TEMPLATE = '''mixed-port: 7890
allow-lan: false
mode: rule
ipv6: true
log-level: info
proxies:
{{proxies}}
proxy-groups:
  - name: {{group_name}}
    type: select
    proxies: {{proxy_names}}
rules:
{{rules}}
'''

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins(
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'unjoined',
    token_hash TEXT UNIQUE,
    join_hash TEXT UNIQUE,
    join_expires INTEGER NOT NULL DEFAULT 0,
    hostname TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    inbounds TEXT NOT NULL DEFAULT '[]',
    revision INTEGER NOT NULL DEFAULT 0,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    desired_hash TEXT NOT NULL DEFAULT '',
    last_report_id TEXT NOT NULL DEFAULT '',
    last_seen INTEGER NOT NULL DEFAULT 0,
    service_running INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    uuid TEXT NOT NULL,
    tuic_pass TEXT NOT NULL,
    ss2022_pass TEXT NOT NULL,
    snell_userkey TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    quota_bytes INTEGER NOT NULL DEFAULT 0,
    quota_period TEXT NOT NULL DEFAULT 'monthly',
    subscription_token TEXT NOT NULL UNIQUE,
    subscription_name TEXT NOT NULL DEFAULT 'plzquick',
    subscription_enabled INTEGER NOT NULL DEFAULT 1,
    subscription_expires_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS assignments(
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY(user_id, node_id)
);
CREATE INDEX IF NOT EXISTS assignments_node ON assignments(node_id);

CREATE TABLE IF NOT EXISTS traffic_daily(
    date TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    up INTEGER NOT NULL DEFAULT 0,
    down INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(date, node_id, user_id)
);
CREATE INDEX IF NOT EXISTS traffic_daily_user_date ON traffic_daily(user_id, date);
CREATE INDEX IF NOT EXISTS traffic_daily_date ON traffic_daily(date);

CREATE TABLE IF NOT EXISTS activity_daily(
    date TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(date, node_id, user_id, kind, value)
);
CREATE INDEX IF NOT EXISTS activity_daily_date ON activity_daily(date);
CREATE INDEX IF NOT EXISTS activity_daily_user_kind ON activity_daily(user_id, kind, date);

CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""

# === center/validators.py ===
class APIError(Exception):
    def __init__(self, status, message, code="", **detail):
        self.code, self.detail = code, detail
        self.status = status
        self.message = message
        super().__init__(message)


def now():
    return int(time.time())


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def integer(value, label, minimum=0, maximum=MAX_BYTES):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise APIError(400, f"{label} 超出允许范围")
    return value


def text_value(value, label, minimum=1, maximum=128):
    if not isinstance(value, str):
        raise APIError(400, f"{label} 必须是文本")
    value = value.strip()
    if not minimum <= len(value) <= maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise APIError(400, f"{label} 长度或字符不合法")
    return value


def error_text(value, label):
    if not isinstance(value, str) or len(value) > 3000:
        raise APIError(400, f"{label} 必须是长度不超过 3000 的文本")
    return " ".join(value.split())[:1500]


def boolean(value, label):
    if not isinstance(value, bool):
        raise APIError(400, f"{label} 必须是布尔值")
    return value


def valid_name(value):
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise APIError(400, "用户名仅允许 1–32 位英文字母或数字")
    return value


def valid_uuid(value):
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError()
        result = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise APIError(400, "UUID 格式不正确")
    return result


def valid_tuic(value):
    if not isinstance(value, str) or not PASS_RE.fullmatch(value):
        raise APIError(400, "TUIC 密码须为 6–128 位字母、数字、下划线或连字符")
    return value


def gen_ss2022_pass():
    return base64.b64encode(secrets.token_bytes(16)).decode("ascii")


def gen_snell_userkey():
    return secrets.token_hex(16)


def valid_ss2022_pass(value):
    if not isinstance(value, str) or not SS2022_PASS_RE.fullmatch(value):
        raise APIError(400, f"SS-2022 密钥须为 {SS2022_METHOD} 所需的 16 字节标准 Base64")
    return value


def valid_snell_userkey(value):
    if not isinstance(value, str) or not SNELL_USERKEY_RE.fullmatch(value):
        raise APIError(400, "Snell UserKey 须为 6–128 位字母、数字、下划线或连字符")
    return value


def valid_snell_psk(value):
    if not isinstance(value, str):
        raise APIError(400, "Snell PSK 必须是文本")
    raw = value.encode("utf-8")
    if not 12 <= len(raw) <= 255 or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise APIError(400, "Snell PSK 须为 12–255 字节且不能包含空白或控制字符")
    return value


def password_hash(password):
    salt = secrets.token_hex(16)
    encoded = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt}${encoded.hex()}"


def password_matches(password, stored):
    try:
        algo, rounds, salt, expected = stored.split("$")
        if algo != "pbkdf2_sha256" or not 1 <= int(rounds) <= 2_000_000:
            return False
        encoded = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(encoded.hex(), expected)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_admin_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise APIError(400, "管理员密码须为 12–256 个字符")
    return password


def node_id_valid(value):
    if not isinstance(value, str) or not NODE_RE.fullmatch(value):
        raise APIError(400, "服务器 ID 不合法")
    return value


def user_id_valid(value):
    if not isinstance(value, str) or not USER_RE.fullmatch(value):
        raise APIError(400, "用户 ID 不合法")
    return value

# === center/db.py ===
class DBMixin:
    def __init__(self, directory):
        if sqlite3.sqlite_version_info < (3, 24, 0):
            raise RuntimeError("需要 SQLite 3.24 或更新版本，请使用带有新版 sqlite3 的 Python")
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "center.db"
        self.maintenance_lock = threading.Lock()
        self.last_maintenance = 0.0
        self._local = threading.local()
        self._connections = []
        self._connections_lock = threading.Lock()
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            db.execute("INSERT OR IGNORE INTO settings VALUES('timezone_offset','480')")
            db.execute("INSERT OR IGNORE INTO settings VALUES('activity_retention_days',?)", (str(DEFAULT_ACTIVITY_RETENTION_DAYS),))
            db.execute("INSERT OR IGNORE INTO settings VALUES('clash_template',?)", (DEFAULT_CLASH_TEMPLATE,))
            db.execute("INSERT OR IGNORE INTO settings VALUES('node_name_template',?)", (DEFAULT_NODE_NAME_TEMPLATE,))
            db.execute("COMMIT")
        os.chmod(self.path, 0o600)

    def _get_conn(self):
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA synchronous=FULL")
            self._local.db = db
            with self._connections_lock:
                self._connections.append(db)
        return db

    def close_current_thread(self):
        db = getattr(self._local, "db", None)
        if db is not None:
            self._local.db = None
            with self._connections_lock:
                with contextlib.suppress(ValueError):
                    self._connections.remove(db)
            with contextlib.suppress(Exception):
                db.close()

    def close(self):
        with self._connections_lock:
            conns, self._connections = self._connections, []
        for db in conns:
            with contextlib.suppress(Exception):
                db.close()
        self._local = threading.local()

    @contextlib.contextmanager
    def connect(self):
        yield self._get_conn()

    @contextlib.contextmanager
    def read_transaction(self):
        with self.connect() as db:
            db.execute("BEGIN DEFERRED")
            try:
                yield db
            finally:
                if db.in_transaction:
                    db.execute("ROLLBACK")

    @contextlib.contextmanager
    def transaction(self):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def audit(db, actor, action, detail):
        db.execute(
            "INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
            (now(), str(actor)[:80], action, str(detail)[:1000]),
        )

    @staticmethod
    def _tz_offset(db):
        row = db.execute("SELECT value FROM settings WHERE key='timezone_offset'").fetchone()
        return int(row[0]) if row else 480

    @staticmethod
    def _today_str(offset):
        tz = dt.timezone(dt.timedelta(minutes=offset))
        return dt.datetime.now(tz).strftime("%Y-%m-%d")

    def maintain(self, force=False):
        if not force and time.monotonic() - self.last_maintenance < 600:
            return
        if not self.maintenance_lock.acquire(blocking=False):
            return
        try:
            with self.transaction() as db:
                offset = self._tz_offset(db)
                tz = dt.timezone(dt.timedelta(minutes=offset))
                today = dt.datetime.now(tz).date()
                traffic_cutoff = (today - dt.timedelta(days=TRAFFIC_RETENTION_DAYS)).isoformat()
                activity_days = self._activity_retention(db)
                activity_cutoff = (today - dt.timedelta(days=activity_days)).isoformat()
                db.execute("DELETE FROM sessions WHERE expires_at<=?", (now(),))
                db.execute("DELETE FROM traffic_daily WHERE date<?", (traffic_cutoff,))
                db.execute("DELETE FROM activity_daily WHERE date<?", (activity_cutoff,))
                db.execute("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 10000)")
            self.last_maintenance = time.monotonic()
        finally:
            self.maintenance_lock.release()

    @contextlib.contextmanager
    def backup(self):
        handle, pathname = tempfile.mkstemp(prefix="center-backup-", suffix=".db", dir=self.directory)
        os.close(handle)
        try:
            with self.connect() as src:
                dest = sqlite3.connect(pathname)
                try:
                    src.backup(dest)
                    dest.execute("DELETE FROM sessions")
                    dest.commit()
                finally:
                    dest.close()
            yield Path(pathname)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(pathname)

# === center/store_auth.py ===
class AuthMixin:
    def initialize_admin(self, username, password, reset=False):
        username = text_value(username, "管理员名称", 1, 64)
        validate_admin_password(password)
        encoded = password_hash(password)
        with self.transaction() as db:
            exists = db.execute("SELECT 1 FROM admins WHERE username=?", (username,)).fetchone()
            if exists and not reset:
                raise APIError(409, "管理员已存在；更换密码请使用 --reset-admin")
            if not exists and reset:
                raise APIError(404, "管理员不存在")
            if exists:
                db.execute("UPDATE admins SET password_hash=? WHERE username=?", (encoded, username))
                db.execute("DELETE FROM sessions WHERE username=?", (username,))
            else:
                db.execute("INSERT INTO admins VALUES(?,?,?)", (username, encoded, now()))
            self.audit(db, "local", "admin.reset" if reset else "admin.create", username)

    def has_admin(self):
        with self.connect() as db:
            return bool(db.execute("SELECT 1 FROM admins LIMIT 1").fetchone())

    def login(self, username, password):
        with self.connect() as db:
            row = db.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
        # Spend the same KDF work for unknown names without revealing account existence.
        if row:
            good = password_matches(password, row[0])
        else:
            password_matches(password, f"pbkdf2_sha256${PASSWORD_ITERATIONS}$" + "0" * 32 + "$" + "0" * 64)
            good = False
        if not good:
            raise APIError(401, "账号或密码不正确")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.transaction() as db:
            current = db.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
            if not current or not hmac.compare_digest(current[0], row[0]):
                raise APIError(401, "密码刚刚发生变化，请重新登录")
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (now(),))
            # Retain at most ten current sessions for each administrator.
            db.execute("DELETE FROM sessions WHERE username=? AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE username=? ORDER BY created_at DESC LIMIT 9)", (username, username))
            db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (digest(token), username, csrf, now(), now() + SESSION_SECONDS))
            self.audit(db, username, "login", "网页登录")
        return token, {"username": username, "csrf": csrf, "version": VERSION}

    def session(self, token):
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise APIError(401, "请先登录")
        with self.connect() as db:
            row = db.execute("SELECT username,csrf,expires_at FROM sessions WHERE token_hash=?", (digest(token),)).fetchone()
        if not row or row["expires_at"] <= now():
            raise APIError(401, "登录已过期，请重新登录")
        return dict(row)

    def logout(self, token):
        with self.transaction() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(token),))

    def change_password(self, username, old_password, new_password):
        validate_admin_password(new_password)
        with self.connect() as db:
            row = db.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
        if not row or not password_matches(old_password, row[0]):
            raise APIError(403, "当前密码不正确")
        encoded = password_hash(new_password)
        with self.transaction() as db:
            # Compare-and-swap guards simultaneous password change requests.
            result = db.execute("UPDATE admins SET password_hash=? WHERE username=? AND password_hash=?", (encoded, username, row[0]))
            if not result.rowcount:
                raise APIError(409, "密码已被另一个操作修改，请重新登录")
            db.execute("DELETE FROM sessions WHERE username=?", (username,))
            self.audit(db, username, "admin.password", "修改密码并注销全部会话")

# === center/store_nodes.py ===
class NodesMixin:
    def create_node(self, name, actor):
        name = text_value(name, "服务器名称", 1, 80)
        ident = "n_" + uuid.uuid4().hex
        code = secrets.token_urlsafe(32)
        expires = now() + 600
        with self.transaction() as db:
            db.execute(
                "INSERT INTO nodes(id,name,status,join_hash,join_expires,created_at) VALUES(?,?,?,?,?,?)",
                (ident, name, "unjoined", digest(code), expires, now()),
            )
            self.audit(db, actor, "node.create", name)
        return {"node_id": ident, "join_code": code, "expires_at": expires, "name": name}

    def rename_node(self, ident, name, actor):
        node_id_valid(ident)
        name = text_value(name, "服务器名称", 1, 80)
        with self.transaction() as db:
            node = self._node(db, ident)
            changed = node["name"] != name
            if changed:
                db.execute("UPDATE nodes SET name=? WHERE id=?", (name, ident))
                self.audit(db, actor, "node.rename", node["name"] + " → " + name)
        return {"node_id": ident, "name": name, "changed": changed}

    def reissue_join(self, ident, actor):
        node_id_valid(ident)
        code = secrets.token_urlsafe(32)
        expires = now() + 600
        with self.transaction() as db:
            node = self._node(db, ident)
            if node["status"] == "deleted":
                raise APIError(409, "请先恢复归档服务器再生成接入码")
            db.execute("UPDATE nodes SET join_hash=?,join_expires=? WHERE id=?", (digest(code), expires, ident))
            self.audit(db, actor, "node.join-code", node["name"])
        return {"node_id": ident, "join_code": code, "expires_at": expires, "name": node["name"]}

    @staticmethod
    def _node(db, ident):
        node = db.execute("SELECT * FROM nodes WHERE id=?", (ident,)).fetchone()
        if not node:
            raise APIError(404, "服务器不存在")
        return node

    @staticmethod
    def _clean_inbounds(inbounds):
        if not isinstance(inbounds, list) or len(inbounds) > 2000:
            raise APIError(400, "入口清单格式不正确或过大")
        clean = []
        for value in inbounds:
            if not isinstance(value, dict):
                raise APIError(400, "入口清单格式不正确")
            proto = str(value.get("type", "")).split("-", 1)[0]
            if proto not in PROTOCOL_SPECS:
                continue
            item = {
                "name": text_value(value.get("name", "入口"), "入口名称", 1, 160),
                "tag": text_value(value.get("tag", "unknown"), "入口标签", 1, 160),
                "type": text_value(value.get("type", "unknown"), "入口类型", 1, 64),
                "port": integer(value.get("port"), "入口端口", 1, 65535),
            }
            if "server" in value:
                field = text_value(value["server"], "订阅 server", 0, 253)
                if any(c.isspace() or c in "/?#@\\" for c in field):
                    raise APIError(400, "订阅 server 格式不正确")
                item["server"] = field
            if proto == "ss2022":
                if "method" in value:
                    method = text_value(value["method"], "SS-2022 加密方式", 1, 64)
                    if method != SS2022_METHOD:
                        raise APIError(400, "不支持的 SS-2022 加密方式")
                    item["method"] = method
                if "server_key" in value:
                    item["server_key"] = valid_ss2022_pass(value["server_key"])
            elif proto == "snell":
                if "psk" in value:
                    item["psk"] = valid_snell_psk(value["psk"])
                if "version" in value:
                    item["version"] = integer(value["version"], "Snell 版本", 6, 6)
                if "mode" in value:
                    mode = text_value(value["mode"], "Snell 模式", 1, 32)
                    if mode not in SNELL_MODES:
                        raise APIError(400, "不支持的 Snell 模式")
                    item["mode"] = mode
            else:
                for key in ("sni", "public_key", "short_id"):
                    if key in value:
                        field = text_value(value[key], "订阅 " + key, 0, 253)
                        if any(c.isspace() or c in "/?#@\\" for c in field):
                            raise APIError(400, "订阅 " + key + " 格式不正确")
                        if key == "public_key" and field and not re.fullmatch(r"[A-Za-z0-9_-]{43}", field):
                            raise APIError(400, "Reality 公钥格式不正确")
                        if key == "short_id" and (len(field) % 2 or not re.fullmatch(r"[0-9a-fA-F]{0,16}", field)):
                            raise APIError(400, "Reality Short ID 格式不正确")
                        item[key] = field
                if "skip_cert_verify" in value:
                    item["skip_cert_verify"] = boolean(value["skip_cert_verify"], "跳过证书验证")
            clean.append(item)
        return clean

    @staticmethod
    def _protocol(data):
        if not isinstance(data, dict) or type(data.get("protocol")) is not int or data["protocol"] != PROTOCOL:
            raise APIError(400, "协议版本不兼容，请更新中控与 Agent")

    @staticmethod
    def _authenticated_node(db, ident, token):
        node_id_valid(ident)
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise APIError(401, "节点认证失败", "auth_invalid")
        node = db.execute("SELECT * FROM nodes WHERE id=?", (ident,)).fetchone()
        if not node or node["status"] != "active" or not hmac.compare_digest(node["token_hash"] or "", digest(token)):
            raise APIError(401, "节点凭据已失效", "auth_invalid")
        return node

    def join(self, data):
        self._protocol(data)
        code = text_value(data.get("join_code"), "接入码", 16, 256)
        hostname = text_value(data.get("hostname", "unknown"), "主机名", 1, 255)
        agent_version = text_value(data.get("agent_version", "unknown"), "Agent 版本", 1, 64)
        inbounds = self._clean_inbounds(data.get("inbounds", []))
        import_local = boolean(data.get("import_local_users", False), "导入本机用户")
        local_users = data.get("users", [])
        if import_local and (not isinstance(local_users, list) or len(local_users) > 2000):
            raise APIError(400, "用户清单格式不正确或过大")

        skipped = []
        imported_count = 0
        token = secrets.token_urlsafe(32)
        with self.transaction() as db:
            node = db.execute("SELECT * FROM nodes WHERE join_hash=?", (digest(code),)).fetchone()
            if not node or node["join_expires"] <= now() or node["status"] not in ("unjoined", "detached", "active"):
                raise APIError(403, "接入码不存在、已过期或已使用", "join_invalid")
            ident = node["id"]
            if import_local:
                for raw in local_users:
                    if not isinstance(raw, dict):
                        skipped.append("无效用户记录（已跳过）")
                        continue
                    raw_name = str(raw.get("name", ""))
                    try:
                        name = valid_name(raw.get("name"))
                        user_uuid = valid_uuid(raw.get("uuid"))
                        tuic_pass = valid_tuic(raw.get("tuic_pass"))
                        ss_pass = valid_ss2022_pass(raw.get("ss2022_pass")) if raw.get("ss2022_pass") else gen_ss2022_pass()
                        snell_key = valid_snell_userkey(raw.get("snell_userkey")) if raw.get("snell_userkey") else gen_snell_userkey()
                    except APIError:
                        skipped.append(f"{raw_name or '未知'}（凭据格式无效，已跳过）")
                        continue
                    existing = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
                    if existing:
                        if existing["uuid"] == user_uuid:
                            db.execute("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", (existing["id"], ident))
                            imported_count += 1
                        else:
                            skipped.append(f"{name}（用户名或凭据与中控冲突，已跳过）")
                        continue
                    conflict = db.execute(
                        "SELECT 1 FROM users WHERE uuid=? OR ss2022_pass=? OR snell_userkey=? LIMIT 1",
                        (user_uuid, ss_pass, snell_key),
                    ).fetchone()
                    if conflict:
                        skipped.append(f"{name}（用户名或凭据与中控冲突，已跳过）")
                        continue
                    uid = "u_" + uuid.uuid4().hex
                    ts = now()
                    db.execute(
                        """INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,
                           subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at)
                           VALUES(?,?,?,?,?,?,1,0,'monthly',?,'plzquick',1,0,?,?)""",
                        (uid, name, user_uuid, tuic_pass, ss_pass, snell_key, secrets.token_urlsafe(32), ts, ts),
                    )
                    db.execute("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", (uid, ident))
                    imported_count += 1
            revision = max(node["revision"], 1)
            db.execute(
                """UPDATE nodes SET status='active',token_hash=?,join_hash=NULL,join_expires=0,
                   hostname=?,agent_version=?,inbounds=?,revision=?,applied_revision=0,
                   desired_hash='',last_seen=?,last_error='' WHERE id=?""",
                (digest(token), hostname, agent_version, canonical(inbounds), revision, now(), ident),
            )
            offset = self._tz_offset(db)
            self.audit(db, ident, "node.join", f"{node['name']}：已接入，导入 {imported_count} 位用户，跳过 {len(skipped)} 位")
        return {
            "protocol": PROTOCOL,
            "node_id": ident,
            "node_name": node["name"],
            "node_token": token,
            "tz_offset": offset,
            "imported_count": imported_count,
            "skipped": skipped,
        }

    def revoke_node(self, ident, actor):
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            db.execute(
                """UPDATE nodes SET status='detached',token_hash=NULL,join_hash=NULL,join_expires=0,
                   applied_revision=0,last_error='',service_running=0 WHERE id=?""",
                (ident,),
            )
            self.audit(db, actor, "node.detach", node["name"] + "：已解绑，保留历史流量")
        return {"ok": True, "status": "detached"}

    def delete_node(self, ident, actor):
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            db.execute(
                """UPDATE nodes SET status='deleted',token_hash=NULL,join_hash=NULL,join_expires=0,
                   applied_revision=0,last_error='',service_running=0 WHERE id=?""",
                (ident,),
            )
            self.audit(db, actor, "node.delete", node["name"] + "：已归档，保留历史流量")
        return {"ok": True, "status": "deleted"}

    def restore_node(self, ident, actor):
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            if node["status"] != "deleted":
                raise APIError(409, "服务器未归档，无法恢复")
            db.execute("UPDATE nodes SET status='detached' WHERE id=?", (ident,))
            self.audit(db, actor, "node.restore", node["name"] + "：恢复为已解绑")
        return {"ok": True, "status": "detached"}

# === center/store_sync.py ===
class SyncMixin:
    @staticmethod
    def _clean_date(value):
        if not isinstance(value, str) or not DATE_RE.fullmatch(value):
            raise APIError(400, "日期格式不正确")
        return value

    @staticmethod
    def _clean_activity_value(value):
        if not isinstance(value, str):
            return ""
        cleaned = "".join(c for c in value.strip() if ord(c) >= 32 and ord(c) != 127)
        return cleaned[:253]

    def _desired_users(self, db, node_id, offset):
        quotas = self._quota_values(db, offset=offset)
        rows = db.execute(
            """SELECT u.id,u.name,u.uuid,u.tuic_pass,u.ss2022_pass,u.snell_userkey
               FROM users u JOIN assignments a ON a.user_id=u.id
               WHERE a.node_id=? AND u.enabled=1
               ORDER BY u.id""",
            (node_id,),
        ).fetchall()
        users = []
        for r in rows:
            if quotas.get(r["id"], {}).get("quota_blocked"):
                continue
            users.append({
                "id": r["id"],
                "name": r["name"],
                "uuid": r["uuid"],
                "tuic_pass": r["tuic_pass"],
                "ss2022_pass": r["ss2022_pass"],
                "snell_userkey": r["snell_userkey"],
            })
        return users, digest(canonical(users))

    def sync(self, data, token):
        self._protocol(data)
        ident = node_id_valid(data.get("node_id"))
        applied = integer(data.get("applied_revision", 0), "已应用版本", 0)
        version = text_value(data.get("agent_version", "unknown"), "Agent 版本", 1, 64)
        running = boolean(data.get("service_running", False), "运行状态")
        last_error = error_text(data.get("last_error", ""), "节点错误")
        report_id = data.get("report_id", "")
        if not isinstance(report_id, str) or len(report_id) > 128:
            raise APIError(400, "上报标识格式不正确")
        traffic_delta = data.get("traffic_delta") or []
        domain_counts = data.get("domain_counts") or []
        source_counts = data.get("source_counts") or []
        if not isinstance(traffic_delta, list) or len(traffic_delta) > 5000:
            raise APIError(400, "流量上报列表格式不正确或过大")
        if not isinstance(domain_counts, list) or len(domain_counts) > 10000:
            raise APIError(400, "域名上报列表格式不正确或过大")
        if not isinstance(source_counts, list) or len(source_counts) > 5000:
            raise APIError(400, "来源 IP 上报列表格式不正确或过大")

        with self.transaction() as db:
            node = self._authenticated_node(db, ident, token)
            if "inbounds" in data and data["inbounds"] is not None:
                inbounds = self._clean_inbounds(data["inbounds"])
                db.execute("UPDATE nodes SET inbounds=? WHERE id=?", (canonical(inbounds), ident))

            if report_id and report_id != node["last_report_id"]:
                assigned = {r[0] for r in db.execute("SELECT user_id FROM assignments WHERE node_id=?", (ident,))}
                for item in traffic_delta:
                    if not isinstance(item, dict):
                        raise APIError(400, "流量增量格式错误")
                    uid = item.get("user_id", "")
                    if uid not in assigned:
                        continue
                    day = self._clean_date(item.get("date"))
                    up = integer(item.get("up", 0), "上传字节")
                    down = integer(item.get("down", 0), "下载字节")
                    if up or down:
                        db.execute(
                            """INSERT INTO traffic_daily(date,node_id,user_id,up,down) VALUES(?,?,?,?,?)
                               ON CONFLICT(date,node_id,user_id) DO UPDATE SET
                               up=traffic_daily.up+excluded.up,down=traffic_daily.down+excluded.down""",
                            (day, ident, uid, up, down),
                        )
                for kind, items in (("domain", domain_counts), ("source_ip", source_counts)):
                    for item in items:
                        if not isinstance(item, dict):
                            raise APIError(400, "行为计数格式错误")
                        uid = item.get("user_id", "")
                        if uid not in assigned:
                            continue
                        day = self._clean_date(item.get("date"))
                        val = self._clean_activity_value(item.get("value", ""))
                        cnt = integer(item.get("count", 0), "访问次数", 0, 10_000_000)
                        if val and cnt:
                            db.execute(
                                """INSERT INTO activity_daily(date,node_id,user_id,kind,value,count) VALUES(?,?,?,?,?,?)
                                   ON CONFLICT(date,node_id,user_id,kind,value) DO UPDATE SET
                                   count=activity_daily.count+excluded.count""",
                                (day, ident, uid, kind, val, cnt),
                            )
                db.execute("UPDATE nodes SET last_report_id=? WHERE id=?", (report_id, ident))

            offset = self._tz_offset(db)
            users, desired_hash = self._desired_users(db, ident, offset)
            revision = node["revision"]
            if desired_hash != node["desired_hash"]:
                revision = max(revision, 0) + 1
            db.execute(
                """UPDATE nodes SET last_seen=?,agent_version=?,applied_revision=?,service_running=?,
                   last_error=?,revision=?,desired_hash=? WHERE id=?""",
                (now(), version, applied, int(running), last_error, revision, desired_hash, ident),
            )
        return {
            "protocol": PROTOCOL,
            "node_id": ident,
            "revision": revision,
            "tz_offset": offset,
            "users": users,
        }

# === center/store_activity.py ===
class ActivityMixin:
    @staticmethod
    def _activity_retention(db):
        row = db.execute("SELECT value FROM settings WHERE key='activity_retention_days'").fetchone()
        val = int(row[0]) if row else DEFAULT_ACTIVITY_RETENTION_DAYS
        return max(1, min(90, val))

    def activity(self, query):
        uid, nid, search = (query.get(key, [""])[0] for key in ("user_id", "node_id", "q"))
        if uid:
            user_id_valid(uid)
        if nid:
            node_id_valid(nid)
        search = text_value(search, "搜索域名", 0, 100)
        try:
            days = integer(int(query.get("days", ["7"])[0]), "时间范围", 1, 90)
        except (ValueError, TypeError):
            raise APIError(400, "时间范围不合法")

        with self.read_transaction() as db:
            retention = self._activity_retention(db)
            days = min(days, retention)
            offset = self._tz_offset(db)
            tz = dt.timezone(dt.timedelta(minutes=offset))
            today = dt.datetime.now(tz).date()
            since = (today - dt.timedelta(days=days - 1)).isoformat()

            conds = ["date>=?"]
            params = [since]
            if uid:
                conds.append("user_id=?")
                params.append(uid)
            if nid:
                conds.append("node_id=?")
                params.append(nid)
            base_where = " AND ".join(conds)

            domain_where = base_where + " AND kind='domain'"
            domain_params = list(params)
            if search:
                domain_where += " AND instr(lower(value),lower(?))>0"
                domain_params.append(search)

            daily_map = {
                r["date"]: r["cnt"]
                for r in db.execute(
                    f"SELECT date,SUM(count) cnt FROM activity_daily WHERE {domain_where} GROUP BY date ORDER BY date",
                    domain_params,
                )
            }
            daily = []
            for i in range(days):
                day_str = (today - dt.timedelta(days=days - 1 - i)).isoformat()
                daily.append({"date": day_str, "count": daily_map.get(day_str, 0)})

            domain_hits = sum(r["count"] for r in daily)
            unique_domains = db.execute(
                f"SELECT COUNT(DISTINCT value) FROM activity_daily WHERE {domain_where}",
                domain_params,
            ).fetchone()[0]
            unique_ips = db.execute(
                f"SELECT COUNT(DISTINCT value) FROM activity_daily WHERE {base_where} AND kind='source_ip'",
                params,
            ).fetchone()[0]
            last_date = db.execute(
                f"SELECT MAX(date) FROM activity_daily WHERE {base_where}",
                params,
            ).fetchone()[0] or ""

            domains = [
                dict(r)
                for r in db.execute(
                    f"SELECT value name,SUM(count) count FROM activity_daily WHERE {domain_where} GROUP BY value ORDER BY count DESC,value LIMIT 20",
                    domain_params,
                )
            ]
            sources = [
                dict(r)
                for r in db.execute(
                    f"SELECT value name,SUM(count) count FROM activity_daily WHERE {base_where} AND kind='source_ip' GROUP BY value ORDER BY count DESC,value LIMIT 20",
                    params,
                )
            ]
            users = [dict(r) for r in db.execute("SELECT id,name FROM users ORDER BY name COLLATE NOCASE")]
            nodes = [dict(r) for r in db.execute("SELECT id,name FROM nodes ORDER BY name COLLATE NOCASE")]

        return {
            "summary": {
                "domain_hits": domain_hits,
                "unique_domains": unique_domains,
                "unique_ips": unique_ips,
                "last_date": last_date,
            },
            "daily": daily,
            "domains": domains,
            "sources": sources,
            "users": users,
            "nodes": nodes,
            "days": days,
            "retention_days": retention,
            "timezone_offset": offset,
        }

# === center/store_users.py ===
class UsersMixin:
    @staticmethod
    def _check_node_ids(db, node_ids):
        if not isinstance(node_ids, list) or len(node_ids) > 2000 or any(not isinstance(x, str) for x in node_ids) or len(set(node_ids)) != len(node_ids):
            raise APIError(400, "授权服务器列表格式不正确")
        for start in range(0, len(node_ids), 500):
            chunk = node_ids[start:start + 500]
            marks = ",".join("?" for _ in chunk)
            rows = db.execute(f"SELECT id FROM nodes WHERE status='active' AND id IN ({marks})", chunk).fetchall()
            if len(rows) != len(chunk):
                raise APIError(409, "服务器尚未接入或已解绑，请刷新授权列表")

    @staticmethod
    def _check_global_creds(db, uid, creds):
        for col in USER_CRED_FIELDS:
            val = creds[col]
            if col == "tuic_pass":
                continue
            hit = db.execute(f"SELECT name FROM users WHERE {col}=? AND id!=? LIMIT 1", (val, uid or "")).fetchone()
            if hit:
                raise APIError(409, f"用户 {hit['name']} 已使用相同 {col}，请先核实凭据")

    def save_user(self, data, actor, uid=None):
        if not isinstance(data, dict):
            raise APIError(400, "用户资料格式错误")
        if uid:
            user_id_valid(uid)
        with self.transaction() as db:
            old = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
            if uid and not old:
                raise APIError(404, "用户不存在")
            name = valid_name(data.get("name", old["name"] if old else None))
            reset = data.get("reset_credentials", False)
            boolean(reset, "重置凭据")
            creds = {
                "uuid": valid_uuid(str(uuid.uuid4()) if reset else data.get("uuid") or (old["uuid"] if old else str(uuid.uuid4()))),
                "tuic_pass": valid_tuic(secrets.token_urlsafe(24) if reset else data.get("tuic_pass") or (old["tuic_pass"] if old else secrets.token_urlsafe(24))),
                "ss2022_pass": valid_ss2022_pass(gen_ss2022_pass() if reset else data.get("ss2022_pass") or (old["ss2022_pass"] if old else gen_ss2022_pass())),
                "snell_userkey": valid_snell_userkey(gen_snell_userkey() if reset else data.get("snell_userkey") or (old["snell_userkey"] if old else gen_snell_userkey())),
            }
            enabled = boolean(data.get("enabled", bool(old["enabled"]) if old else True), "启用状态")
            quota = integer(data.get("quota_bytes", old["quota_bytes"] if old else 0), "流量额度", 0)
            quota_period = data.get("quota_period", old["quota_period"] if old else "monthly")
            if quota_period not in ("monthly", "total"):
                raise APIError(400, "额度周期必须为每月或累计")
            before = {
                r[0]
                for r in db.execute(
                    "SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND n.status='active'",
                    (uid,),
                )
            } if uid else set()
            node_ids = data.get("node_ids", sorted(before))
            self._check_node_ids(db, node_ids)
            if db.execute("SELECT 1 FROM users WHERE name=? AND id!=?", (name, uid or "")).fetchone():
                raise APIError(409, "用户名已存在")
            self._check_global_creds(db, uid, creds)
            changed = (
                not old
                or old["name"] != name
                or any(old[k] != creds[k] for k in USER_CRED_FIELDS)
                or bool(old["enabled"]) != enabled
                or before != set(node_ids)
                or old["quota_bytes"] != quota
                or old["quota_period"] != quota_period
            )
            ts = now()
            uid = uid or "u_" + uuid.uuid4().hex
            if old:
                db.execute(
                    """UPDATE users SET name=?,uuid=?,tuic_pass=?,ss2022_pass=?,snell_userkey=?,
                       enabled=?,quota_bytes=?,quota_period=?,updated_at=? WHERE id=?""",
                    (name, creds["uuid"], creds["tuic_pass"], creds["ss2022_pass"], creds["snell_userkey"], int(enabled), quota, quota_period, ts, uid),
                )
            else:
                db.execute(
                    """INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,
                       subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,'plzquick',1,0,?,?)""",
                    (uid, name, creds["uuid"], creds["tuic_pass"], creds["ss2022_pass"], creds["snell_userkey"], int(enabled), quota, quota_period, secrets.token_urlsafe(32), ts, ts),
                )
            db.execute("DELETE FROM assignments WHERE user_id=? AND node_id IN (SELECT id FROM nodes WHERE status='active')", (uid,))
            for ident in node_ids:
                db.execute("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", (uid, ident))
            if changed:
                self.audit(db, actor, "user.update" if old else "user.create", f"{name}：{'启用' if enabled else '禁用'}，授权 {len(node_ids)} 台服务器" + ("，重置凭据" if reset else ""))
            requires_sync = bool(changed and (before or node_ids))
        return {"id": uid, "ok": True, "changed": bool(changed), "requires_sync": requires_sync}

    def delete_user(self, uid, actor):
        user_id_valid(uid)
        with self.transaction() as db:
            user = db.execute("SELECT name FROM users WHERE id=?", (uid,)).fetchone()
            if not user:
                raise APIError(404, "用户不存在")
            db.execute("DELETE FROM users WHERE id=?", (uid,))
            self.audit(db, actor, "user.delete", user["name"] + "：永久删除用户、授权、流量和订阅")
        return {"ok": True}

    def _quota_values(self, db, offset=None, uid=None):
        if offset is None:
            offset = self._tz_offset(db)
        tz = dt.timezone(dt.timedelta(minutes=offset))
        today = dt.datetime.now(tz).date()
        month_start = today.replace(day=1).isoformat()
        next_year = today.year + (1 if today.month == 12 else 0)
        next_month = 1 if today.month == 12 else today.month + 1
        next_month_dt = dt.datetime(next_year, next_month, 1, tzinfo=tz)
        month_end = next_month_dt.date().isoformat()
        reset_ts = int(next_month_dt.timestamp())

        args = (uid,) if uid else ()
        rows = db.execute("SELECT id,quota_bytes,quota_period FROM users" + (" WHERE id=?" if uid else ""), args).fetchall()
        values = {
            r["id"]: {
                "quota_bytes": r["quota_bytes"],
                "quota_period": r["quota_period"],
                "quota_up": 0,
                "quota_down": 0,
                "quota_reset": reset_ts if r["quota_period"] == "monthly" else 0,
            }
            for r in rows
        }
        where_uid = " AND t.user_id=?" if uid else ""
        for r in db.execute(f"SELECT t.user_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t JOIN users u ON u.id=t.user_id WHERE u.quota_period='total'{where_uid} GROUP BY t.user_id", args):
            if r["user_id"] in values:
                values[r["user_id"]]["quota_up"] += r["up"] or 0
                values[r["user_id"]]["quota_down"] += r["down"] or 0
        for r in db.execute(f"SELECT t.user_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t JOIN users u ON u.id=t.user_id WHERE u.quota_period='monthly' AND t.date>=? AND t.date<?{where_uid} GROUP BY t.user_id", (month_start, month_end) + args):
            if r["user_id"] in values:
                values[r["user_id"]]["quota_up"] += r["up"] or 0
                values[r["user_id"]]["quota_down"] += r["down"] or 0
        for entry in values.values():
            entry["quota_used"] = entry["quota_up"] + entry["quota_down"]
            entry["quota_blocked"] = bool(entry["quota_bytes"] and entry["quota_used"] >= entry["quota_bytes"])
            entry["quota_remaining"] = max(0, entry["quota_bytes"] - entry["quota_used"]) if entry["quota_bytes"] else None
        return values

# === center/store_subscriptions.py ===
class SubscriptionsMixin:
    @staticmethod
    def _subscription_nodes(db, user, template=None, node_map=None):
        proxies, links, missing = [], [], []
        if template is None:
            stored = db.execute("SELECT value FROM settings WHERE key='node_name_template'").fetchone()
            template = stored[0] if stored else DEFAULT_NODE_NAME_TEMPLATE
        labels = set()
        if node_map is not None:
            nodes = node_map.get(user["id"], [])
        else:
            nodes = db.execute(
                """SELECT n.id,n.name,n.inbounds FROM nodes n
                   JOIN assignments a ON a.node_id=n.id
                   WHERE a.user_id=? AND n.status='active'
                   ORDER BY n.name,n.id""",
                (user["id"],),
            )
        for node in nodes:
            inbounds = [i for i in json.loads(node["inbounds"] or "[]") if str(i.get("type", "")).split("-", 1)[0] in PROTOCOL_SPECS]
            if not inbounds:
                missing.append(node["name"])
            for index, inbound in enumerate(inbounds):
                kind = inbound["type"].split("-", 1)[0]
                server = inbound.get("server", "")
                if kind == "ss2022":
                    server_key = inbound.get("server_key", "")
                    method = inbound.get("method", SS2022_METHOD)
                    user_key = user["ss2022_pass"]
                    if not server or not server_key or not user_key:
                        missing.append(node["name"] + " / " + inbound["name"])
                        continue
                elif kind == "snell":
                    psk = inbound.get("psk", "")
                    mode = inbound.get("mode", "default")
                    user_key = user["snell_userkey"]
                    if not server or not psk or not user_key:
                        missing.append(node["name"] + " / " + inbound["name"])
                        continue
                else:
                    sni = inbound.get("sni", "")
                    if kind not in ("vless", "tuic") or not server or not sni or (kind == "vless" and not inbound.get("public_key")):
                        missing.append(node["name"] + " / " + inbound["name"])
                        continue
                fields = {"server": node["name"], "inbound": inbound["name"], "username": user["name"], "index": str(index + 1)}
                label = re.sub(r"\{\{(server|inbound|username|index)\}\}", lambda match: fields[match[1]], template)
                if label in labels:
                    label += f" · {node['id'][-6:]}-{index+1}"
                while label in labels:
                    label += "-2"
                labels.add(label)
                host = "[" + server + "]" if ":" in server and not server.startswith("[") else server
                if kind == "ss2022":
                    combined = server_key + ":" + user_key
                    proxy = {"name": label, "type": "ss", "server": server.strip("[]"), "port": inbound["port"], "cipher": method, "password": combined, "udp": True}
                    proxies.append(proxy)
                    links.append(f"ss://{method}:{urllib.parse.quote(combined, safe='')}@{host}:{inbound['port']}#{urllib.parse.quote(label, safe='')}")
                    continue
                if kind == "snell":
                    proxy = {"name": label, "type": "snell", "server": server.strip("[]"), "port": inbound["port"], "psk": psk, "userkey": user_key, "version": SNELL_VERSION, "mode": mode, "udp": True, "reuse": True}
                    query = {"version": SNELL_VERSION, "reuse": "true", "mode": mode, "userkey": user_key}
                    proxies.append(proxy)
                    links.append(f"snell://{urllib.parse.quote(psk, safe='')}@{host}:{inbound['port']}?{urllib.parse.urlencode(query, quote_via=urllib.parse.quote)}#{urllib.parse.quote(label, safe='')}")
                    continue
                proxy = {"name": label, "type": kind, "server": server.strip("[]"), "port": inbound["port"], "uuid": user["uuid"]}
                if kind == "vless":
                    proxy.update(network="tcp", udp=True, tls=True, flow="xtls-rprx-vision", servername=sni)
                    proxy["client-fingerprint"] = "chrome"
                    proxy["reality-opts"] = {"public-key": inbound["public_key"], "short-id": inbound.get("short_id", "")}
                    query = {"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality", "sni": sni,
                             "fp": "chrome", "pbk": inbound["public_key"], "sid": inbound.get("short_id", ""), "type": "tcp", "headerType": "none"}
                    authority = user["uuid"]
                else:
                    proxy.update(password=user["tuic_pass"], sni=sni, alpn=["h3"])
                    proxy["skip-cert-verify"] = inbound.get("skip_cert_verify", True)
                    proxy["congestion-controller"] = "bbr"
                    proxy["udp-relay-mode"] = "native"
                    query = {"congestion_control": "bbr", "alpn": "h3", "sni": sni,
                             "allow_insecure": "1" if proxy["skip-cert-verify"] else "0"}
                    authority = user["uuid"] + ":" + urllib.parse.quote(user["tuic_pass"], safe="")
                proxies.append(proxy)
                links.append(f"{kind}://{authority}@{host}:{inbound['port']}?{urllib.parse.urlencode(query, quote_via=urllib.parse.quote)}#{urllib.parse.quote(label, safe='')}")
        return proxies, links, missing

    def subscription_info(self, uid, actor=None, reset=False, data=None):
        user_id_valid(uid)
        if data is None and not reset:
            with self.read_transaction() as db:
                user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                if not user:
                    raise APIError(404, "用户不存在")
                quota = self._quota_values(db, uid=uid)[uid]
                return self._subscription_metadata(db, user, quota)
        with self.transaction() as db:
            user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not user:
                raise APIError(404, "用户不存在")
            if data is not None:
                if not isinstance(data, dict):
                    raise APIError(400, "订阅设置格式错误")
                title = text_value(data.get("subscription_name", user["subscription_name"]), "订阅名称", 1, 80)
                enabled = boolean(data.get("subscription_enabled", bool(user["subscription_enabled"])), "订阅启用状态")
                expires = integer(data.get("subscription_expires_at", user["subscription_expires_at"]), "订阅到期时间", 0, 253402300799)
                db.execute("UPDATE users SET subscription_name=?,subscription_enabled=?,subscription_expires_at=? WHERE id=?", (title, int(enabled), expires, uid))
                self.audit(db, actor, "user.subscription.update", user["name"] + "：更新订阅设置")
            if reset:
                db.execute("UPDATE users SET subscription_token=? WHERE id=?", (secrets.token_urlsafe(32), uid))
                self.audit(db, actor, "user.subscription.reset", user["name"])
            user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            quota = self._quota_values(db, uid=uid)[uid]
            return self._subscription_metadata(db, user, quota)

    def _subscription_metadata(self, db, user, quota, template=None, node_map=None):
        proxies, _, missing = self._subscription_nodes(db, user, template=template, node_map=node_map)
        path = "/sub/" + user["subscription_token"]
        return {
            "id": user["id"],
            "name": user["name"],
            "enabled": bool(user["enabled"]),
            **quota,
            "subscription_name": user["subscription_name"],
            "subscription_enabled": bool(user["subscription_enabled"]),
            "subscription_expires_at": user["subscription_expires_at"],
            "subscription_expired": bool(user["subscription_expires_at"] and user["subscription_expires_at"] <= now()),
            "url": path,
            "clash": path + "/clash",
            "v2ray": path + "/v2ray",
            "nodes_count": len(proxies),
            "missing": missing,
        }

    def list_subscriptions(self):
        with self.read_transaction() as db:
            users = db.execute("SELECT * FROM users ORDER BY name COLLATE NOCASE").fetchall()
            quotas = self._quota_values(db)
            stored = db.execute("SELECT value FROM settings WHERE key='node_name_template'").fetchone()
            template = stored[0] if stored else DEFAULT_NODE_NAME_TEMPLATE
            node_map = {}
            for row in db.execute(
                """SELECT a.user_id,n.id,n.name,n.inbounds FROM assignments a
                   JOIN nodes n ON n.id=a.node_id WHERE n.status='active' ORDER BY n.name,n.id"""
            ):
                node_map.setdefault(row["user_id"], []).append(row)
            return {
                "subscriptions": [
                    self._subscription_metadata(db, user, quotas[user["id"]], template=template, node_map=node_map)
                    for user in users
                ]
            }

    @staticmethod
    def subscription_format(kind=None, user_agent="", accept=""):
        if kind is not None and kind not in ("auto", "clash", "v2ray"):
            raise APIError(400, "订阅格式必须为 auto、clash 或 v2ray")
        if kind in ("clash", "v2ray"):
            return kind
        agent = user_agent.lower()
        if "v2ray" in agent:
            return "v2ray"
        if any(name in agent for name in ("clash", "mihomo", "stash")):
            return "clash"
        for item in accept.lower().split(","):
            parts = [part.strip() for part in item.split(";")]
            if parts[0] in ("text/yaml", "application/yaml", "application/x-yaml"):
                try:
                    quality = next((float(part[2:]) for part in parts[1:] if part.startswith("q=")), 1)
                except ValueError:
                    quality = 0
                if quality > 0:
                    return "clash"
        return "v2ray"

    def subscription(self, token, kind=None, user_agent="", accept=""):
        kind = self.subscription_format(kind, user_agent, accept)
        with self.read_transaction() as db:
            user = db.execute("SELECT * FROM users WHERE subscription_token=?", (token,)).fetchone()
            if not user:
                raise APIError(404, "订阅不存在")
            if not user["subscription_enabled"]:
                raise APIError(403, "订阅已停用")
            if user["subscription_expires_at"] and user["subscription_expires_at"] <= now():
                raise APIError(403, "订阅已过期")
            quota = self._quota_values(db, uid=user["id"])[user["id"]]
            if not user["enabled"] or quota["quota_blocked"]:
                raise APIError(403, "用户已停用" if not user["enabled"] else "流量额度已用尽")
            proxies, links, _ = self._subscription_nodes(db, user)
            if not proxies:
                raise APIError(409, "没有可导出的节点，请授权服务器，并更新节点端脚本后同步订阅信息")
            if kind == "clash":
                group_name, number = "PROXY", 2
                proxy_names = {p["name"] for p in proxies}
                while group_name in proxy_names:
                    group_name = "PROXY" + str(number)
                    number += 1
                group = {"name": group_name, "type": "select", "proxies": [p["name"] for p in proxies]}
                replacements = {
                    "proxies": "\n".join("  - " + json.dumps(p, ensure_ascii=False) for p in proxies),
                    "proxy_names": json.dumps(group["proxies"], ensure_ascii=False),
                    "subscription_name": json.dumps(user["subscription_name"], ensure_ascii=False),
                    "group_name": json.dumps(group_name),
                    "proxy_groups": "  - " + json.dumps(group, ensure_ascii=False),
                    "rules": "  - " + json.dumps("MATCH," + group_name),
                }
                template = db.execute("SELECT value FROM settings WHERE key='clash_template'").fetchone()[0]
                body = re.sub(r"\{\{(proxies|proxy_names|subscription_name|group_name|proxy_groups|rules)\}\}", lambda match: replacements[match[1]], template).rstrip() + "\n"
                content_type, suffix = "text/yaml; charset=utf-8", "yaml"
            else:
                body = base64.b64encode(("\n".join(links) + "\n").encode("utf-8")).decode("ascii")
                content_type, suffix = "text/plain; charset=utf-8", "txt"
            userinfo = f"upload={quota['quota_up']}; download={quota['quota_down']}"
            if quota["quota_bytes"]:
                userinfo += f"; total={quota['quota_bytes']}"
            if user["subscription_expires_at"]:
                userinfo += f"; expire={user['subscription_expires_at']}"
            headers = {
                "Subscription-Userinfo": userinfo,
                "Profile-Title": "base64:" + base64.b64encode(user["subscription_name"].encode("utf-8")).decode("ascii"),
                "Vary": "User-Agent, Accept",
                "profile-update-interval": "6",
                "Content-Disposition": 'attachment; filename="subscription.' + suffix + "\"; filename*=UTF-8''" + urllib.parse.quote(user["subscription_name"] + "." + suffix, safe=""),
            }
            return body.encode("utf-8"), content_type, headers

# === center/store_reports.py ===
class ReportsMixin:
    @classmethod
    def _time_bounds(cls, db):
        offset = cls._tz_offset(db)
        tz = dt.timezone(dt.timedelta(minutes=offset))
        today_date = dt.datetime.now(tz).date()
        month_start = today_date.replace(day=1).isoformat()
        next_year = today_date.year + (1 if today_date.month == 12 else 0)
        next_month = 1 if today_date.month == 12 else today_date.month + 1
        month_end = dt.date(next_year, next_month, 1).isoformat()
        return offset, today_date, month_start, month_end

    @staticmethod
    def _sum(rows):
        up, down = 0, 0
        for row in rows:
            up += int(row[0] or 0)
            down += int(row[1] or 0)
        return {"up": up, "down": down, "total": up + down}

    @staticmethod
    def _month_period(db, offset, today_date, selected=None):
        latest = today_date.strftime("%Y-%m")
        cutoff = (today_date - dt.timedelta(days=TRAFFIC_RETENTION_DAYS)).isoformat()
        oldest = db.execute("SELECT MIN(date) FROM traffic_daily").fetchone()[0]
        first_str = min(today_date.isoformat(), max(cutoff, oldest or today_date.isoformat()))
        first_date = dt.date.fromisoformat(first_str)
        first_index = first_date.year * 12 + first_date.month - 1
        last_index = today_date.year * 12 + today_date.month - 1
        months = [f"{idx // 12:04d}-{idx % 12 + 1:02d}" for idx in range(last_index, first_index - 1, -1)]
        selected = latest if selected in (None, "latest") else selected
        if not isinstance(selected, str) or selected not in months:
            raise APIError(400, "该月份没有可查询的保留记录，请选择下拉框中的月份")
        year, month = map(int, selected.split("-"))
        start_date = dt.date(year, month, 1)
        next_year = year + (1 if month == 12 else 0)
        next_month = 1 if month == 12 else month + 1
        end_date = dt.date(next_year, next_month, 1)
        return {
            "month": selected,
            "months": months,
            "latest_month": latest,
            "start": start_date.isoformat(),
            "end": end_date.isoformat(),
            "partial": start_date.isoformat() < cutoff,
            "retained_since": cutoff,
        }

    def list_users(self, selected_month=None):
        with self.read_transaction() as db:
            offset, today_date, month_start, month_end = self._time_bounds(db)
            today_str = today_date.isoformat()
            period = self._month_period(db, offset, today_date, selected_month)
            rows = db.execute(
                """SELECT id,name,enabled,created_at,updated_at,quota_bytes,quota_period
                   FROM users ORDER BY name COLLATE NOCASE"""
            ).fetchall()
            totals, today_vals, month_vals, period_vals = {}, {}, {}, {}
            for r in db.execute("SELECT user_id,SUM(up) up,SUM(down) down FROM traffic_daily GROUP BY user_id"):
                totals[r["user_id"]] = {"up": r["up"] or 0, "down": r["down"] or 0}
            for r in db.execute(
                """SELECT user_id,
                          SUM(CASE WHEN date=? THEN up+down ELSE 0 END) today_total,
                          SUM(CASE WHEN date>=? AND date<? THEN up+down ELSE 0 END) month_total,
                          SUM(CASE WHEN date>=? AND date<? THEN up ELSE 0 END) period_up,
                          SUM(CASE WHEN date>=? AND date<? THEN down ELSE 0 END) period_down
                   FROM traffic_daily GROUP BY user_id""",
                (today_str, month_start, month_end, period["start"], period["end"], period["start"], period["end"]),
            ):
                uid = r["user_id"]
                today_vals[uid] = r["today_total"] or 0
                month_vals[uid] = r["month_total"] or 0
                period_vals[uid] = {"period_up": r["period_up"] or 0, "period_down": r["period_down"] or 0}
            assignments = {}
            for r in db.execute(
                """SELECT a.user_id,n.id,n.name,n.status,n.revision,n.applied_revision,n.last_seen
                   FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE n.status='active'"""
            ):
                assignments.setdefault(r["user_id"], []).append(
                    {k: r[k] for k in ("id", "name", "status", "revision", "applied_revision", "last_seen")}
                )
            quota_values = self._quota_values(db, offset=offset)
            result = []
            for row in rows:
                item = dict(row)
                item["enabled"] = bool(item["enabled"])
                item.update(totals.get(row["id"], {"up": 0, "down": 0}))
                item["total"] = item["up"] + item["down"]
                item["today"] = today_vals.get(row["id"], 0)
                item["month"] = month_vals.get(row["id"], 0)
                item["nodes"] = assignments.get(row["id"], [])
                pv = period_vals.get(row["id"], {"period_up": 0, "period_down": 0})
                item.update(pv)
                item["period_total"] = pv["period_up"] + pv["period_down"]
                item.update(quota_values.get(row["id"], {}))
                result.append(item)
            return {
                "users": result,
                "timezone_offset": offset,
                "period": period,
                "detail_retention_days": TRAFFIC_RETENTION_DAYS,
            }

    def user_detail(self, uid):
        user_id_valid(uid)
        with self.read_transaction() as db:
            row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                raise APIError(404, "用户不存在")
            result = dict(row)
            result["enabled"] = bool(result["enabled"])
            result["subscription_enabled"] = bool(result["subscription_enabled"])
            result["node_ids"] = [
                r[0]
                for r in db.execute(
                    "SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND n.status='active'",
                    (uid,),
                )
            ]
            return result

    def list_nodes(self):
        with self.read_transaction() as db:
            cutoff = now() - ONLINE_SECONDS
            counts = {
                r["node_id"]: r["count"]
                for r in db.execute("SELECT node_id,COUNT(*) count FROM assignments GROUP BY node_id")
            }
            totals = {
                r["node_id"]: {"up": r["up"] or 0, "down": r["down"] or 0, "total": (r["up"] or 0) + (r["down"] or 0)}
                for r in db.execute("SELECT node_id,SUM(up) up,SUM(down) down FROM traffic_daily GROUP BY node_id")
            }
            result = []
            for row in db.execute("SELECT * FROM nodes ORDER BY created_at DESC,id"):
                item = {
                    k: row[k]
                    for k in (
                        "id", "name", "status", "hostname", "agent_version",
                        "revision", "applied_revision", "last_seen", "service_running",
                        "last_error", "created_at", "join_expires",
                    )
                }
                item["registered"] = bool(row["token_hash"])
                item["online"] = bool(row["status"] == "active" and row["last_seen"] >= cutoff)
                item["service_running"] = bool(row["service_running"])
                item["inbounds"] = json.loads(row["inbounds"] or "[]")
                item["users_count"] = counts.get(row["id"], 0)
                item.update(totals.get(row["id"], {"up": 0, "down": 0, "total": 0}))
                result.append(item)
            return {"nodes": result, "server_time": now()}

    def overview(self):
        with self.read_transaction() as db:
            offset, today_date, month_start, month_end = self._time_bounds(db)
            today_str = today_date.isoformat()
            lifetime = self._sum(db.execute("SELECT SUM(up),SUM(down) FROM traffic_daily"))
            daily = self._sum(db.execute("SELECT SUM(up),SUM(down) FROM traffic_daily WHERE date=?", (today_str,)))
            monthly = self._sum(
                db.execute("SELECT SUM(up),SUM(down) FROM traffic_daily WHERE date>=? AND date<?", (month_start, month_end))
            )
            nodes = db.execute("SELECT status,last_seen,revision,applied_revision,last_error FROM nodes").fetchall()
            quotas = self._quota_values(db, offset=offset)
            users_rows = db.execute("SELECT id,enabled FROM users").fetchall()
            enabled_users = sum(1 for u in users_rows if u["enabled"] and not quotas.get(u["id"], {}).get("quota_blocked"))
            active = [n for n in nodes if n["status"] == "active"]
            cutoff = now() - ONLINE_SECONDS
            return {
                "version": VERSION,
                "server_time": now(),
                "timezone_offset": offset,
                "users": len(users_rows),
                "enabled_users": enabled_users,
                "nodes": len(active),
                "online_nodes": sum(1 for n in active if n["last_seen"] >= cutoff),
                "pending_nodes": sum(1 for n in nodes if n["status"] == "unjoined"),
                "unsynced_nodes": sum(1 for n in active if n["revision"] != n["applied_revision"]),
                "error_nodes": sum(1 for n in active if n["last_error"]),
                "lifetime": lifetime,
                "today": daily,
                "month": monthly,
                "last_report_at": max((n["last_seen"] for n in nodes), default=0),
                "detail_retention_days": TRAFFIC_RETENTION_DAYS,
            }

    def traffic(self, uid=None, node_id=None, days=30, selected_month=None):
        if uid:
            user_id_valid(uid)
        if node_id:
            node_id_valid(node_id)
        days = integer(days, "日期范围", 1, MAX_CHART_DAYS)
        clauses, params = [], []
        if uid:
            clauses.append("t.user_id=?")
            params.append(uid)
        if node_id:
            clauses.append("t.node_id=?")
            params.append(node_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.read_transaction() as db:
            offset, today_date, _, _ = self._time_bounds(db)
            totals = self._sum(db.execute("SELECT SUM(t.up),SUM(t.down) FROM traffic_daily t" + where, params))
            period = None
            if selected_month is not None:
                period = self._month_period(db, offset, today_date, selected_month)
                start_str, end_str = period["start"], period["end"]
                start_date = dt.date.fromisoformat(start_str)
                end_date = dt.date.fromisoformat(end_str)
                num_days = (end_date - start_date).days
            else:
                start_date = today_date - dt.timedelta(days=days - 1)
                end_date = today_date + dt.timedelta(days=1)
                start_str, end_str = start_date.isoformat(), end_date.isoformat()
                num_days = days
            range_where = where + (" AND " if where else " WHERE ") + "t.date>=? AND t.date<?"
            day_map = {}
            for r in db.execute(
                f"SELECT t.date,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t{range_where} GROUP BY t.date",
                params + [start_str, end_str],
            ):
                day_map[r["date"]] = {"up": r["up"] or 0, "down": r["down"] or 0}
            daily = []
            for i in range(num_days):
                key = (start_date + dt.timedelta(days=i)).isoformat()
                entry = day_map.get(key, {"up": 0, "down": 0})
                daily.append({"date": key, "up": entry["up"], "down": entry["down"], "total": entry["up"] + entry["down"]})
            names = {r["id"]: r["name"] for r in db.execute("SELECT id,name FROM nodes")}
            if period is not None:
                period.update(self._sum((row["up"], row["down"]) for row in daily))
                node_rows = db.execute(
                    f"SELECT t.node_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t{range_where} GROUP BY t.node_id",
                    params + [start_str, end_str],
                )
            else:
                node_rows = db.execute(
                    f"SELECT t.node_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t{where} GROUP BY t.node_id",
                    params,
                )
            by_node = [
                {
                    "id": r["node_id"],
                    "name": names.get(r["node_id"], r["node_id"]),
                    "up": r["up"] or 0,
                    "down": r["down"] or 0,
                    "total": (r["up"] or 0) + (r["down"] or 0),
                }
                for r in node_rows
            ]
            by_node.sort(key=lambda n: n["total"], reverse=True)
            return {
                "lifetime": totals,
                "daily": daily,
                "by_node": by_node,
                "timezone_offset": offset,
                "detail_retention_days": TRAFFIC_RETENTION_DAYS,
                "period": period,
            }

    def logs(self):
        with self.connect() as db:
            return {"logs": [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]}

    def settings(self):
        with self.connect() as db:
            values = {
                r[0]: int(r[1]) if r[0] in ("timezone_offset", "activity_retention_days") else r[1]
                for r in db.execute("SELECT key,value FROM settings")
            }
            values.setdefault("timezone_offset", 480)
            values.setdefault("activity_retention_days", DEFAULT_ACTIVITY_RETENTION_DAYS)
            return values

    def save_settings(self, data, actor):
        if not isinstance(data, dict):
            raise APIError(400, "设置格式错误")
        with self.transaction() as db:
            if "timezone_offset" in data:
                offset = integer(data["timezone_offset"], "时区偏移", -720, 840)
                if offset % 15:
                    raise APIError(400, "时区偏移必须是 15 分钟的整数倍")
                db.execute("UPDATE settings SET value=? WHERE key='timezone_offset'", (str(offset),))
                self.audit(db, actor, "settings.timezone", f"UTC 偏移 {offset} 分钟")
            if "activity_retention_days" in data:
                days = integer(data["activity_retention_days"], "行为记录保留天数", 1, 90)
                db.execute("UPDATE settings SET value=? WHERE key='activity_retention_days'", (str(days),))
                self.audit(db, actor, "settings.activity", f"activity_retention_days={days}")
            for key, allowed in (
                ("node_name_template", {"server", "inbound", "username", "index"}),
                ("clash_template", {"proxies", "proxy_names", "subscription_name", "group_name", "proxy_groups", "rules"}),
            ):
                if key not in data:
                    continue
                value = data[key]
                limit = 64000 if key == "clash_template" else 160
                if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 and c not in "\n\r\t" for c in value):
                    raise APIError(400, "模板为空、过长或包含无效字符")
                if key == "node_name_template" and any(c in value for c in "\n\r\t"):
                    raise APIError(400, "节点名称模板须为单行文本")
                fields = re.findall(r"\{\{(.*?)\}\}", value)
                if any(field not in allowed for field in fields):
                    raise APIError(400, "模板包含未知占位符")
                if key == "clash_template":
                    if fields.count("proxies") != 1:
                        raise APIError(400, "Clash 模板必须包含一个 {{proxies}} 占位符")
                    if any(line.strip() == "{{proxies}}" and line != "{{proxies}}" for line in value.splitlines()):
                        raise APIError(400, "{{proxies}} 占位符必须顶格独占一行，避免 YAML 缩进错位")
                db.execute("UPDATE settings SET value=? WHERE key=?", (value, key))
                self.audit(db, actor, "settings.subscription", "更新订阅模板")
        return {"ok": True}

# === center/store.py ===
class Store(
    DBMixin,
    AuthMixin,
    NodesMixin,
    SyncMixin,
    ActivityMixin,
    UsersMixin,
    SubscriptionsMixin,
    ReportsMixin,
):
    pass

# === center/updater.py ===
class RateLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.failures = {}
        self.ip_hits = {}

    def check(self, key, ip=None):
        stamp = time.monotonic()
        ip_key = ip if ip is not None else key.split("|", 1)[0]
        with self.lock:
            hits = [x for x in self.ip_hits.get(ip_key, []) if x > stamp - 60]
            if len(hits) >= 30:
                self.ip_hits[ip_key] = hits
                raise APIError(429, "登录请求过于频繁，请一分钟后重试")
            hits.append(stamp)
            self.ip_hits[ip_key] = hits
            if len(self.ip_hits) > 5000:
                self.ip_hits = {k: [v for v in times if v > stamp - 60] for k, times in self.ip_hits.items() if any(v > stamp - 60 for v in times)}
            values = [x for x in self.failures.get(key, []) if x > stamp - 900]
            self.failures[key] = values
            if len(values) >= 8:
                raise APIError(429, "登录失败次数过多，请 15 分钟后重试")
            if len(self.failures) > 5000:
                self.failures = {k: [v for v in times if v > stamp - 900] for k, times in self.failures.items() if any(v > stamp - 900 for v in times)}

    def fail(self, key):
        with self.lock:
            self.failures.setdefault(key, []).append(time.monotonic())

    def success(self, key):
        with self.lock:
            self.failures.pop(key, None)


def _is_disallowed_ip(addr):
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not addr.is_global


def _check_update_dns(url, dev=False):
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if dev and host in ("127.0.0.1", "localhost", "::1"):
        return
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("更新地址域名解析失败") from exc
    if not infos:
        raise ValueError("更新地址域名解析失败")
    for _, _, _, _, sockaddr in infos:
        addr = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        if _is_disallowed_ip(addr):
            raise ValueError("生产环境更新地址不能指向内网或本机地址")


class SafeHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, dev=False):
        super().__init__()
        self.dev = dev

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = normalize_update_url(newurl, self.dev)
        _check_update_dns(target, self.dev)
        return super().redirect_request(req, fp, code, msg, headers, target)


def normalize_update_url(value, dev=False):
    if not isinstance(value, str) or not value.strip() or any(c.isspace() for c in value):
        raise ValueError("更新地址格式不正确")
    parsed = urllib.parse.urlsplit(value.strip())
    if parsed.username or parsed.password or parsed.fragment or not parsed.hostname:
        raise ValueError("更新地址不合法")
    try:
        parsed.port
    except ValueError:
        raise ValueError("更新地址端口不合法")
    if parsed.scheme != "https":
        if not dev or parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("生产环境更新地址必须使用 HTTPS")
    if not dev:
        host = parsed.hostname.rstrip(".")
        if host.lower() == "localhost":
            raise ValueError("生产环境更新地址不能指向内网或本机地址")
        try:
            addr = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            addr = None
        if addr is not None and _is_disallowed_ip(addr):
            raise ValueError("生产环境更新地址不能指向内网或本机地址")
    return value.strip()


class Updater:
    def __init__(self, script_path, url, dev=False):
        self.script_path = Path(script_path).resolve()
        self.url = normalize_update_url(url, dev)
        self.dev = dev
        self._lock = threading.Lock()

    def can_write(self):
        parent_ok = os.access(self.script_path.parent, os.W_OK)
        file_ok = not self.script_path.exists() or os.access(self.script_path, os.W_OK)
        return bool(parent_ok and file_ok)

    def fetch(self):
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            SafeHTTPSRedirect(self.dev),
        )
        req = urllib.request.Request(self.url, headers={"User-Agent": "center-panel/" + VERSION, "Cache-Control": "no-cache"})
        try:
            target = normalize_update_url(self.url, self.dev)
            _check_update_dns(target, self.dev)
            with opener.open(req, timeout=15) as resp:
                raw = resp.read(MAX_UPDATE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise APIError(502, f"获取远端版本失败（HTTP {exc.code}）")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise APIError(502, "无法连接更新源，请检查网络访问：" + type(exc).__name__)
        if not raw or len(raw) > MAX_UPDATE_BYTES:
            raise APIError(502, "远端脚本体积异常，已拒绝更新")
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise APIError(502, "远端脚本不是有效的 UTF-8 文本")
        if UPDATE_MARKER not in source:
            raise APIError(502, "远端内容缺少中控版本标识，已拒绝覆盖")
        match = VERSION_RE.search(source)
        if not match:
            raise APIError(502, "远端脚本缺少有效的 VERSION 声明")
        remote_version = match.group(1)
        try:
            compile(source, str(self.script_path.name), "exec")
        except SyntaxError:
            raise APIError(502, "远端脚本语法检查未通过，已拒绝更新")
        remote_sha256 = hashlib.sha256(raw).hexdigest()
        local_sha256 = ""
        with contextlib.suppress(OSError):
            local_sha256 = hashlib.sha256(self.script_path.read_bytes()).hexdigest()
        return {
            "raw": raw,
            "remote_version": remote_version,
            "remote_sha256": remote_sha256,
            "same_content": bool(local_sha256 and hmac.compare_digest(local_sha256, remote_sha256)),
        }

    def check(self):
        if not self._lock.acquire(blocking=False):
            raise APIError(409, "已有更新任务正在进行，请稍候")
        try:
            info = self.fetch()
            return {
                "current_version": VERSION,
                "remote_version": info["remote_version"],
                "has_update": not info["same_content"],
                "same_content": info["same_content"],
                "remote_sha256": info["remote_sha256"],
                "source_url": self.url,
                "can_write": self.can_write(),
            }
        finally:
            self._lock.release()

    def apply(self, store, actor, expected_sha256=None):
        if not self._lock.acquire(blocking=False):
            raise APIError(409, "已有更新任务正在进行，请稍候")
        temp_path = None
        try:
            if not self.can_write():
                raise APIError(403, f"当前运行用户对 {self.script_path.parent} 没有写权限，无法在线更新；请手动替换脚本后重启服务")
            info = self.fetch()
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                    raise APIError(400, "校验摘要格式不正确")
                if not hmac.compare_digest(info["remote_sha256"], expected_sha256):
                    raise APIError(409, "远端脚本刚刚发生变化，请重新点击「检查更新」后再更新")
            mode = 0o755
            with contextlib.suppress(OSError):
                mode = self.script_path.stat().st_mode & 0o777
            fd, temp_name = tempfile.mkstemp(prefix=".center-update-", suffix=".py", dir=str(self.script_path.parent))
            temp_path = Path(temp_name)
            with os.fdopen(fd, "wb") as stream:
                stream.write(info["raw"])
                stream.flush()
                os.fsync(stream.fileno())
            with contextlib.suppress(OSError):
                os.chmod(temp_path, mode)
            # Never copy the live production database (user UUIDs, passwords,
            # subscription tokens, admin hashes) into an untrusted temp script.
            # Validate startup and fresh schema initialization on an empty dir.
            with tempfile.TemporaryDirectory(prefix="center-panel-check-") as check_dir:
                check_path = Path(check_dir)
                with contextlib.suppress(OSError):
                    os.chmod(check_path, 0o700)
                check_cmd = [sys.executable, str(temp_path), "--check", "--data-dir", str(check_path)]
                if self.dev:
                    check_cmd.extend(["--dev", "--origin", "http://127.0.0.1"])
                clean_env = {"PATH": os.environ.get("PATH", ""), "HOME": str(check_path), "PYTHONDONTWRITEBYTECODE": "1"}
                try:
                    proc = subprocess.run(
                        check_cmd,
                        env=clean_env,
                        capture_output=True, text=True, timeout=20, close_fds=True,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    raise APIError(502, "新版中控自检超时或无法启动，已放弃更新，当前服务不受影响")
                if proc.returncode not in (0, 3):
                    raise APIError(502, "新版中控启动与空库初始化自检未通过，已放弃更新，当前服务不受影响")
            backup_path = self.script_path.with_name(self.script_path.name + ".bak")
            if self.script_path.exists():
                shutil.copy2(self.script_path, backup_path)
            os.replace(temp_path, self.script_path)
            temp_path = None
            if hasattr(os, "O_DIRECTORY"):
                with contextlib.suppress(OSError):
                    dir_fd = os.open(str(self.script_path.parent), os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
            with store.transaction() as db:
                store.audit(db, actor, "center.update", f"{VERSION} → {info['remote_version']}（sha256:{info['remote_sha256'][:12]}）")
            return {
                "ok": True,
                "old_version": VERSION,
                "new_version": info["remote_version"],
                "restarting": True,
                "backup": backup_path.name,
            }
        finally:
            if temp_path is not None:
                with contextlib.suppress(OSError):
                    temp_path.unlink()
            self._lock.release()

# === center/static assets ===
SITE_ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">\n  <defs>\n    <linearGradient id="blue" x1="32" y1="2" x2="32" y2="62" gradientUnits="userSpaceOnUse">\n      <stop stop-color="#3978F6"/>\n      <stop offset="1" stop-color="#2354D4"/>\n    </linearGradient>\n  </defs>\n  <rect x="2" y="2" width="60" height="60" rx="17" fill="url(#blue)"/>\n  <path d="M41.7061 20.1097 A16 16 0 1 0 41.7061 43.8903" stroke="white" stroke-width="7" stroke-linecap="round"/>\n  <circle cx="45" cy="32" r="4" fill="#BFD7FF"/>\n</svg>'

SITE_ICON_ICO = base64.b64decode(
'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'
)

HTML = '<!doctype html>\n<html lang="zh-CN">\n<head>\n  <meta charset="utf-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1">\n  <meta name="color-scheme" content="light">\n  <meta name="theme-color" content="#ffffff">\n  <title>Center Panel</title>\n  <link rel="icon" href="/favicon.ico?v=5" sizes="16x16 32x32 48x48 64x64">\n  <link rel="icon" type="image/svg+xml" href="/favicon.svg?v=5" sizes="any">\n  <link rel="stylesheet" href="/assets/app.css">\n  <script src="/assets/app.js" defer></script>\n</head>\n<body>\n  <section id="login" class="login-page" hidden>\n    <div class="login-side">\n      <form id="login-form" class="login-card">\n        <div class="brand"><span class="brand-mark" aria-hidden="true"><img src="/favicon.svg?v=5" width="40" height="40" alt=""></span><span>Center<b>Panel</b></span></div>\n        <h2>登录</h2>\n        <label>管理员账号\n          <input name="username" autocomplete="username" required maxlength="64" placeholder="请输入管理员账号">\n        </label>\n        <label>密码\n          <input name="password" type="password" autocomplete="current-password" required maxlength="256" placeholder="请输入密码">\n        </label>\n        <p id="login-error" class="form-error" role="alert"></p>\n        <button class="primary wide" type="submit">登录</button>\n        <p class="login-note">忘记密码？请在服务器端重置。</p>\n      </form>\n    </div>\n  </section>\n\n  <div id="app" class="app" hidden>\n    <aside class="sidebar">\n      <a href="#overview" class="brand" aria-label="Center Panel 总览">\n        <span class="brand-mark" aria-hidden="true"><img src="/favicon.svg?v=5" width="40" height="40" alt=""></span>\n        <span>Center<b>Panel</b></span>\n      </a>\n      <div class="nav-heading">工作空间</div>\n      <nav id="nav" aria-label="主导航">\n        <button type="button" data-view="overview" class="nav-item active">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1.5"/><rect x="14" y="3.5" width="6.5" height="6.5" rx="1.5"/><rect x="3.5" y="14" width="6.5" height="6.5" rx="1.5"/><rect x="14" y="14" width="6.5" height="6.5" rx="1.5"/></svg>\n          <span class="nav-label">总览</span>\n        </button>\n        <button type="button" data-view="users" class="nav-item">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="3.25"/><path d="M3 20v-2a6 6 0 0 1 12 0v2M16 5a3.25 3.25 0 0 1 0 6.5M17.5 14a5 5 0 0 1 3.5 4.75V20"/></svg>\n          <span class="nav-label">用户管理</span>\n        </button>\n        <button type="button" data-view="nodes" class="nav-item">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="3.5" width="17" height="7" rx="2"/><rect x="3.5" y="13.5" width="17" height="7" rx="2"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/></svg>\n          <span class="nav-label">服务器</span>\n        </button>\n        <button type="button" data-view="subscriptions" class="nav-item">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m10 13 4-4M8 16l-1 1a4.25 4.25 0 0 1-6-6l4-4a4.25 4.25 0 0 1 6 0M16 8l1-1a4.25 4.25 0 0 1 6 6l-4 4a4.25 4.25 0 0 1-6 0" transform="translate(1 -1) scale(.92)"/></svg>\n          <span class="nav-label">订阅</span>\n        </button>\n        <button type="button" data-view="activity" class="nav-item">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>\n          <span class="nav-label">行为分析</span>\n        </button>\n        <button type="button" data-view="logs" class="nav-item">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6M9 12h6M9 16h4"/></svg>\n          <span class="nav-label">操作记录</span>\n        </button>\n        <button type="button" data-view="settings" class="nav-item">\n          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h7M15 7h5M4 17h3M11 17h9"/><circle cx="13" cy="7" r="2"/><circle cx="9" cy="17" r="2"/></svg>\n          <span class="nav-label">设置</span>\n        </button>\n      </nav>\n      <div class="sidebar-bottom">\n        <div class="connected"><i aria-hidden="true"></i>中控已连接</div>\n        <div id="sidebar-origin" class="sidebar-origin"></div>\n        <div class="sidebar-version">Center Panel <span id="version"></span></div>\n      </div>\n    </aside>\n\n    <main class="main">\n      <header class="topbar">\n        <div class="breadcrumbs"><span class="breadcrumb">工作台</span><span class="breadcrumb-slash" aria-hidden="true">/</span><span id="crumb">总览</span></div>\n        <div class="top-actions">\n          <span id="clock" class="muted"></span>\n          <span id="account" class="account"></span>\n          <button type="button" id="logout" class="text-button">退出</button>\n        </div>\n      </header>\n      <div class="workspace">\n        <div class="page-head">\n          <div>\n            <h1 id="page-title">运行总览</h1>\n          </div>\n          <div id="page-actions" class="page-actions"></div>\n        </div>\n        <div id="notice" class="notice" role="status" hidden></div>\n        <div id="filter-bar" class="filter-bar" hidden>\n          <label class="search-label">\n            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/></svg>\n            <input id="search" placeholder="搜索名称、服务器…" aria-label="搜索名称或服务器">\n          </label>\n          <label id="month-filter" class="month-picker" hidden>统计月份<select id="user-month" aria-label="用户统计月份"></select></label>\n        </div>\n        <div id="content"></div>\n        <footer class="page-footer">\n          <span id="last-refresh">正在获取数据</span>\n        </footer>\n      </div>\n    </main>\n  </div>\n\n  <div id="loading" class="loading" role="status">\n    <span class="brand-mark" aria-hidden="true"><img src="/favicon.svg?v=5" width="40" height="40" alt=""></span>\n    <p>正在连接中控…</p>\n  </div>\n  <dialog id="modal" aria-labelledby="modal-title">\n    <div class="modal-header">\n      <div>\n        <h2 id="modal-title"></h2>\n      </div>\n      <button type="button" id="close-modal" class="icon-button" aria-label="关闭">\n        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18"/></svg>\n      </button>\n    </div>\n    <div id="modal-body"></div>\n  </dialog>\n  <div id="toast" role="status" aria-live="polite" hidden></div>\n</body>\n</html>'

CSS = '\n:root {\n  --bg: #ffffff;\n  --panel: #ffffff;\n  --ink: #202124;\n  --muted: #6b7280;\n  --line: #e5e7eb;\n  --accent: #2563eb;\n  --accent-soft: #f1f5ff;\n  --blue: var(--accent);\n  --blue-soft: var(--accent-soft);\n  --green: #17805c;\n  --red: #b85c57;\n  --amber: #a9803c;\n  --navy: #202124;\n  --radius: 14px;\n  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",\n  "Microsoft YaHei", sans-serif;\n  color: var(--ink);\n  font-size: 14px;\n  font-synthesis: none;\n  font-variant-numeric: tabular-nums;\n  -webkit-font-smoothing: antialiased;\n}\n\n* {\n  box-sizing: border-box;\n}\n\n[hidden] {\n  display: none !important;\n}\n\nbody {\n  margin: 0;\n  background: var(--bg);\n}\n\nbutton, input, select {\n  font: inherit;\n}\n\nbutton, a, input, select {\n  -webkit-tap-highlight-color: transparent;\n}\n\nbutton, input, select {\n  min-width: 0;\n}\n\nbutton, a, input, select, summary {\n  touch-action: manipulation;\n}\n\nbutton {\n  padding: 10px 15px;\n  border: 1px solid var(--line);\n  border-radius: 8px;\n  background: var(--panel);\n  color: var(--ink);\n  font-size: 12px;\n  font-weight: 600;\n  cursor: pointer;\n  transition: background 160ms ease, border-color 160ms ease, color 160ms ease;\n}\n\nbutton:hover {\n  background: #f3f3f3;\n  border-color: #d6d6d6;\n}\n\nbutton:disabled {\n  opacity: .5;\n  cursor: wait;\n}\n\nbutton:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible {\n  outline: 3px solid #93b4fa;\n  outline-offset: 3px;\n}\n\na {\n  color: var(--accent);\n  text-decoration: none;\n}\n\na:hover {\n  color: #1d4ed8;\n}\n\nsvg {\n  display: block;\n  flex-shrink: 0;\n}\n\ninput, select {\n  width: 100%;\n  padding: 11px 13px;\n  border: 1px solid #e0e0e0;\n  border-radius: 8px;\n  background: #fff;\n  color: var(--ink);\n  outline: none;\n  transition: border-color 160ms ease, box-shadow 160ms ease;\n}\n\ninput::placeholder {\n  color: #a3a3a3;\n}\n\ninput:focus, select:focus {\n  border-color: #8aaef0;\n  box-shadow: 0 0 0 3px #2563eb14;\n}\n\nlabel {\n  display: block;\n  font-size: 12px;\n  font-weight: 600;\n}\n\nlabel > input, label > select {\n  margin-top: 9px;\n}\n\nh1, h2, h3, p {\n  margin: 0;\n}\n\nh1 {\n  font-size: 30px;\n  letter-spacing: -1px;\n  font-weight: 650;\n  line-height: 1.35;\n}\n\nh2 {\n  font-size: 24px;\n  letter-spacing: -.6px;\n  font-weight: 650;\n}\n\nh3 {\n  font-size: 15px;\n  font-weight: 650;\n}\n\np {\n  line-height: 1.8;\n}\n\nstrong, b {\n  font-weight: 650;\n}\n\n.muted {\n  color: var(--muted);\n  font-weight: 400;\n}\n\n.small {\n  font-size: 11px;\n}\n\n.mono {\n  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;\n  font-size: 11px;\n}\n\n.eyebrow {\n  color: var(--accent);\n  font-size: 10px;\n  font-weight: 650;\n  letter-spacing: 2px;\n}\n\n.wide {\n  width: 100%;\n}\n\n.primary {\n  background: var(--accent);\n  border-color: var(--accent);\n  color: #fff;\n}\n\n.primary:hover {\n  background: #1d4ed8;\n  border-color: #1d4ed8;\n}\n\n.danger {\n  background: #fcf4f2;\n  border-color: #f0ded9;\n  color: var(--red);\n}\n\n.danger:hover {\n  background: #f7e9e5;\n  border-color: #e7c7c0;\n}\n\n.text-button {\n  padding: 7px 9px;\n  background: transparent;\n  border-color: transparent;\n  color: var(--muted);\n  font-weight: 500;\n}\n\n.text-button:hover {\n  background: var(--accent-soft);\n  border-color: transparent;\n  color: var(--accent);\n}\n\n.inline-link {\n  color: var(--accent);\n  font-size: 12px;\n  text-underline-offset: 4px;\n}\n\n.inline-link:hover {\n  text-decoration: underline;\n}\n\n.red-text {\n  color: var(--red);\n}\n\n.brand {\n  display: flex;\n  align-items: center;\n  gap: 12px;\n  width: fit-content;\n  color: var(--ink);\n  font-size: 23px;\n  font-weight: 700;\n  letter-spacing: 1px;\n}\n\n.brand b {\n  display: block;\n  margin-top: 3px;\n  color: var(--muted);\n  font-size: 8px;\n  font-weight: 500;\n  letter-spacing: 1.65px;\n}\n\n.brand-mark {\n  display: inline-flex;\n  align-items: center;\n  justify-content: center;\n  flex-shrink: 0;\n  width: 40px;\n  height: 42px;\n  border: 1px solid #e4e4e4;\n  border-radius: 11px;\n  background: var(--accent-soft);\n  color: var(--accent);\n}\n\n.brand-mark svg {\n  width: 26px;\n  height: 26px;\n}\n\n.app {\n  display: flex;\n  min-height: 100vh;\n}\n\n.sidebar {\n  position: fixed;\n  inset: 0 auto 0 0;\n  z-index: 10;\n  display: flex;\n  flex-direction: column;\n  width: 240px;\n  padding: 35px 23px 25px;\n  border-right: 1px solid var(--line);\n  background: #ffffff;\n}\n\n.sidebar .brand {\n  margin-left: 8px;\n}\n\n.nav-heading {\n  margin: 54px 14px 13px;\n  color: #a0a0a0;\n  font-size: 10px;\n  letter-spacing: 2px;\n}\n\n.nav-item {\n  display: flex;\n  align-items: center;\n  gap: 13px;\n  width: 100%;\n  margin: 5px 0;\n  padding: 13px 14px;\n  border: 1px solid transparent;\n  border-radius: 8px;\n  background: transparent;\n  color: #7d7d7d;\n  text-align: left;\n  font-size: 13px;\n  font-weight: 500;\n}\n\n.nav-item svg {\n  width: 19px;\n  height: 19px;\n}\n\n.nav-item:hover {\n  background: #f3f3f3;\n  border-color: transparent;\n  color: var(--ink);\n}\n\n.nav-item.active {\n  background: #f1f5ff;\n  border-color: #e4eafe;\n  color: #1d4ed8;\n  font-weight: 650;\n}\n\n.nav-label {\n  line-height: 1.3;\n}\n\n.sidebar-bottom {\n  margin-top: auto;\n  padding: 23px 12px 0;\n}\n\n.connected {\n  display: flex;\n  align-items: center;\n  gap: 8px;\n  color: #696969;\n  font-size: 11px;\n}\n\n.connected i {\n  width: 6px;\n  height: 6px;\n  border-radius: 50%;\n  background: #909090;\n  box-shadow: 0 0 0 3px #f2f2f2;\n}\n\n.sidebar-origin {\n  margin: 11px 0 15px;\n  color: #989898;\n  font-size: 10px;\n  line-height: 1.6;\n  overflow-wrap: anywhere;\n}\n\n.sidebar-version {\n  padding-top: 15px;\n  border-top: 1px solid var(--line);\n  color: #a6a6a6;\n  font-size: 10px;\n  letter-spacing: .5px;\n}\n\n.sidebar-version span {\n  margin-left: 6px;\n}\n\n.main {\n  width: calc(100% - 240px);\n  min-width: 0;\n  margin-left: 240px;\n}\n\n.topbar {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 20px;\n  height: 76px;\n  padding: 0 42px;\n  border-bottom: 1px solid var(--line);\n  background: #ffffff;\n  font-size: 11px;\n}\n\n.breadcrumbs {\n  display: flex;\n  align-items: center;\n  flex-shrink: 0;\n}\n\n.breadcrumb {\n  color: #9a9a9a;\n}\n\n.breadcrumb-slash {\n  margin: 0 14px;\n  color: #c3c3c3;\n}\n\n#crumb {\n  color: #646464;\n}\n\n.top-actions {\n  display: flex;\n  align-items: center;\n  gap: 18px;\n  min-width: 0;\n}\n\n#clock {\n  font-size: 10px;\n  letter-spacing: .25px;\n}\n\n.account {\n  max-width: 160px;\n  padding: 6px 11px;\n  overflow: hidden;\n  border: 1px solid #e7e7e7;\n  border-radius: 6px;\n  background: #f3f3f3;\n  color: #717171;\n  text-overflow: ellipsis;\n  white-space: nowrap;\n}\n\n.workspace {\n  width: 100%;\n  max-width: 1480px;\n  margin: 0 auto;\n  padding: 40px 42px 22px;\n}\n\n.page-head {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 24px;\n  margin-bottom: 32px;\n}\n\n.page-head > div:first-child {\n  min-width: 0;\n}\n\n.page-head h1 {\n  margin: 10px 0 8px;\n}\n\n.page-head p {\n  font-size: 12px;\n}\n\n.page-actions {\n  display: flex;\n  flex-shrink: 0;\n  gap: 9px;\n}\n\n.page-actions button {\n  white-space: nowrap;\n}\n\n#content {\n  min-width: 0;\n}\n\n.cards {\n  display: grid;\n  grid-template-columns: repeat(4, minmax(0, 1fr));\n  gap: 16px;\n  margin-bottom: 24px;\n}\n\n.card {\n  min-width: 0;\n  padding: 23px;\n  border: 1px solid var(--line);\n  border-radius: var(--radius);\n  background: var(--panel);\n  box-shadow: 0 2px 3px #33333302;\n}\n\n.metric-title {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 8px;\n  color: #7d7d7d;\n  font-size: 11px;\n}\n\n.metric-icon {\n  display: flex;\n  align-items: center;\n  justify-content: center;\n  flex-shrink: 0;\n  width: 28px;\n  height: 28px;\n  border: 1px solid #ececec;\n  border-radius: 8px;\n  background: #f8f8f8;\n  color: #929292;\n  font-size: 16px;\n}\n\n.metric-icon svg {\n  width: 16px;\n  height: 16px;\n}\n\n.metric-value {\n  margin: 20px 0 15px;\n  color: #383838;\n  font-size: clamp(25px, 2.25vw, 35px);\n  font-weight: 600;\n  letter-spacing: -1.3px;\n  line-height: 1.15;\n}\n\n.metric-value small {\n  margin-left: 6px;\n  color: #919191;\n  font-size: 12px;\n  font-weight: 400;\n  letter-spacing: 0;\n}\n\n.metric-note {\n  color: #919191;\n  font-size: 10px;\n  line-height: 1.7;\n}\n\n.metric-note strong {\n  color: #737373;\n  font-weight: 500;\n}\n\n.metric-primary {\n  border-color: #e5e7eb;\n  background: #ffffff;\n}\n\n.metric-primary .metric-value {\n  color: #202124;\n}\n\n.metric-primary .metric-icon {\n  border-color: #e4e4e4;\n  background: #eeeeee;\n  color: #787878;\n}\n\n.section-grid {\n  display: grid;\n  grid-template-columns: minmax(0, 1.8fr) minmax(260px, 1fr);\n  gap: 22px;\n  margin-bottom: 24px;\n}\n\n.card-head {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 16px;\n  margin-bottom: 20px;\n}\n\n.card-head > div {\n  min-width: 0;\n}\n\n.card-head p {\n  margin-top: 6px;\n  color: var(--muted);\n  font-size: 10px;\n}\n\n.card-head select {\n  width: auto;\n  margin: 0;\n  padding: 7px 10px;\n  font-size: 11px;\n}\n\n.chart-summary {\n  display: flex;\n  flex-wrap: wrap;\n  align-items: baseline;\n  gap: 8px 12px;\n  margin-bottom: 16px;\n}\n\n.chart-summary strong {\n  color: #202124;\n  font-size: 26px;\n  font-weight: 600;\n  letter-spacing: -.9px;\n}\n\n.chart-summary span {\n  color: var(--muted);\n  font-size: 10px;\n  line-height: 1.7;\n}\n\n.chart {\n  display: block;\n  width: 100%;\n  height: auto;\n  overflow: visible;\n}\n\n.chart-empty {\n  padding: 45px 0;\n  color: var(--muted);\n  text-align: center;\n}\n\n.chart-labels {\n  display: flex;\n  justify-content: space-between;\n  gap: 4px;\n  margin-top: 12px;\n  color: #a0a0a0;\n  font-size: 9px;\n}\n\n.chart-legend {\n  display: flex;\n  align-items: center;\n  flex-shrink: 0;\n  gap: 7px;\n  color: #8d8d8d;\n  font-size: 10px;\n}\n\n.chart-legend i {\n  width: 6px;\n  height: 6px;\n  border-radius: 50%;\n  background: var(--accent);\n}\n\n.mini-stat {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 12px;\n  padding: 16px 0;\n  border-bottom: 1px solid #efefef;\n  font-size: 11px;\n}\n\n.mini-stat:last-child {\n  border-bottom: 0;\n  padding-bottom: 2px;\n}\n\n.mini-stat strong {\n  font-size: 18px;\n  font-weight: 600;\n}\n\n.status-row {\n  display: flex;\n  align-items: center;\n  gap: 10px;\n  color: #747474;\n}\n\n.status-dot {\n  width: 6px;\n  height: 6px;\n  border-radius: 50%;\n  background: var(--green);\n}\n\n.status-dot.amber {\n  background: var(--amber);\n}\n\n.status-dot.red {\n  background: var(--red);\n}\n\n.section-header {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 15px;\n  margin: 29px 0 14px;\n}\n\n.section-header span {\n  color: var(--muted);\n  font-size: 11px;\n}\n\n.table-card {\n  padding: 0;\n  overflow: hidden;\n}\n\n.table-scroll {\n  max-width: 100%;\n  overflow: auto;\n  scrollbar-width: thin;\n  scrollbar-color: #d4d4d4 transparent;\n}\n\ntable {\n  width: 100%;\n  border-collapse: collapse;\n  text-align: left;\n  font-size: 12px;\n  white-space: nowrap;\n}\n\nth {\n  padding: 15px 22px;\n  border-bottom: 1px solid var(--line);\n  background: #ffffff;\n  color: #929292;\n  font-size: 10px;\n  font-weight: 500;\n  letter-spacing: .4px;\n}\n\ntd {\n  padding: 19px 22px;\n  border-bottom: 1px solid #efefef;\n  color: #666666;\n}\n\ntr:last-child td {\n  border-bottom: 0;\n}\n\ntbody tr:hover {\n  background: #fbfbfb;\n}\n\n.cell-title {\n  margin-bottom: 5px;\n  color: #444444;\n  font-size: 12px;\n  font-weight: 600;\n}\n\n.cell-sub {\n  color: #a7a7a7;\n  font-size: 10px;\n  letter-spacing: .1px;\n}\n\n.avatar {\n  display: flex;\n  align-items: center;\n  justify-content: center;\n  flex-shrink: 0;\n  width: 34px;\n  height: 34px;\n  margin-right: 12px;\n  border: 1px solid #eaeaea;\n  border-radius: 10px;\n  background: #f3f3f3;\n  color: #7b7b7b;\n  font-size: 12px;\n  font-weight: 650;\n}\n\n.user-cell {\n  display: flex;\n  align-items: center;\n}\n\n.badge {\n  display: inline-flex;\n  align-items: center;\n  gap: 5px;\n  padding: 4px 7px;\n  border: 1px solid #eaeaea;\n  border-radius: 5px;\n  background: #f4f4f4;\n  color: #7a7a7a;\n  font-size: 10px;\n  font-weight: 500;\n  white-space: nowrap;\n}\n\n.badge:before {\n  display: inline-block;\n  width: 4px;\n  height: 4px;\n  border-radius: 50%;\n  background: currentColor;\n  content: "";\n}\n\n.badge.amber {\n  border-color: #efe6ce;\n  background: #faf6eb;\n  color: #aa8843;\n}\n\n.badge.red {\n  border-color: #f0deda;\n  background: #fcf2ef;\n  color: #b57162;\n}\n\n.badge.gray {\n  border-color: #e9e9e9;\n  background: #f4f4f4;\n  color: #979797;\n}\n\n.badge.blue {\n  border-color: #e5e5e5;\n  background: #f3f3f3;\n  color: #7f7f7f;\n}\n\n.node-tags {\n  display: flex;\n  flex-wrap: wrap;\n  gap: 5px;\n  max-width: 230px;\n}\n\n.tag {\n  display: inline-block;\n  max-width: 100%;\n  padding: 4px 7px;\n  overflow: hidden;\n  border: 1px solid #ebebeb;\n  border-radius: 5px;\n  background: #f8f8f8;\n  color: #939393;\n  font-size: 10px;\n  text-overflow: ellipsis;\n}\n\n.table-actions {\n  display: flex;\n  gap: 2px;\n}\n\n.table-actions button {\n  padding: 6px 8px;\n  border-color: transparent;\n  background: transparent;\n  color: #777777;\n  font-size: 11px;\n}\n\n.table-actions button:hover {\n  background: #f2f2f2;\n}\n\n.table-actions button.red {\n  color: var(--red);\n}\n\n.empty {\n  padding: 56px 25px;\n  text-align: center;\n}\n\n.empty-icon {\n  display: inline-flex;\n  align-items: center;\n  justify-content: center;\n  width: 48px;\n  height: 48px;\n  margin-bottom: 17px;\n  border: 1px solid #e6e6e6;\n  border-radius: 13px;\n  background: #f3f3f3;\n  color: #8e8e8e;\n  font-size: 22px;\n}\n\n.empty h3 {\n  font-size: 14px;\n}\n\n.empty p {\n  margin: 9px 0 20px;\n  color: var(--muted);\n  font-size: 12px;\n}\n\n.filter-bar {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 20px;\n  margin-bottom: 20px;\n}\n\n.search-label {\n  position: relative;\n  width: min(340px, 100%);\n}\n\n.search-label svg {\n  position: absolute;\n  top: 13px;\n  left: 13px;\n  width: 16px;\n  height: 16px;\n  color: #9f9f9f;\n  pointer-events: none;\n}\n\n.search-label input {\n  margin: 0;\n  padding: 12px 13px 12px 39px;\n  font-size: 12px;\n}\n\n.checkbox-label {\n  display: flex;\n  align-items: center;\n  gap: 8px;\n  color: var(--muted);\n  font-size: 11px;\n  font-weight: 400;\n}\n\n.checkbox-label input {\n  flex-shrink: 0;\n  width: 15px;\n  height: 15px;\n  margin: 0;\n  accent-color: var(--accent);\n}\n\n.notice {\n  margin-bottom: 22px;\n  padding: 12px 16px;\n  border: 1px solid #e9dfc5;\n  border-radius: 9px;\n  background: #faf7ed;\n  color: #967b48;\n  font-size: 12px;\n  line-height: 1.8;\n  overflow-wrap: anywhere;\n}\n\n.notice.error {\n  border-color: #edd9d5;\n  background: #fbf2ef;\n  color: #ad6a5e;\n}\n\n.page-footer {\n  display: flex;\n  justify-content: space-between;\n  gap: 20px;\n  margin-top: 27px;\n  padding: 13px 0 6px;\n  color: #a6a6a6;\n  font-size: 10px;\n  line-height: 1.6;\n}\n\n.node-grid {\n  display: grid;\n  grid-template-columns: repeat(auto-fill, minmax(min(285px, 100%), 1fr));\n  gap: 20px;\n}\n\n.node-card .card-head {\n  align-items: flex-start;\n}\n\n.node-name {\n  color: #454545;\n  font-size: 16px;\n  font-weight: 600;\n  overflow-wrap: anywhere;\n}\n\n.node-id {\n  margin-top: 7px;\n  color: #a7a7a7;\n  font-size: 10px;\n  overflow-wrap: anywhere;\n}\n\n.node-metrics {\n  display: grid;\n  grid-template-columns: 1fr 1fr;\n  gap: 15px;\n  margin: 23px 0;\n}\n\n.node-metrics span {\n  color: var(--muted);\n  font-size: 10px;\n}\n\n.node-metrics strong {\n  display: block;\n  margin-top: 8px;\n  color: #585858;\n  font-size: 22px;\n  font-weight: 550;\n  letter-spacing: -.5px;\n}\n\n.node-line {\n  display: flex;\n  align-items: baseline;\n  justify-content: space-between;\n  gap: 15px;\n  margin: 12px 0;\n  color: var(--muted);\n  font-size: 11px;\n  line-height: 1.6;\n}\n\n.node-line > span {\n  flex-shrink: 0;\n}\n\n.node-line b {\n  min-width: 0;\n  color: #717171;\n  font-weight: 500;\n  text-align: right;\n  overflow-wrap: anywhere;\n}\n\n.node-buttons {\n  display: flex;\n  flex-wrap: wrap;\n  gap: 7px;\n  margin-top: 20px;\n  padding-top: 18px;\n  border-top: 1px solid var(--line);\n}\n\n.node-buttons button {\n  padding: 8px 10px;\n  font-size: 11px;\n}\n\n.node-error {\n  max-height: 120px;\n  margin-top: 13px;\n  padding: 11px;\n  overflow: auto;\n  border: 1px solid #f0dfd8;\n  border-radius: 7px;\n  background: #fcf4f0;\n  color: #ad7662;\n  font-size: 11px;\n  line-height: 1.7;\n  white-space: pre-wrap;\n  overflow-wrap: anywhere;\n}\n\n.settings-grid {\n  display: grid;\n  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);\n  align-items: start;\n  gap: 23px;\n}\n\n.settings-grid form {\n  display: grid;\n  gap: 19px;\n}\n\n.settings-grid .card-head {\n  margin-bottom: 25px;\n}\n\n.settings-grid p {\n  font-size: 12px;\n}\n\n.settings-grid label {\n  font-size: 12px;\n}\n\n.form-footer {\n  display: flex;\n  flex-wrap: wrap;\n  align-items: center;\n  justify-content: flex-end;\n  gap: 9px;\n  margin-top: 8px;\n  padding-top: 21px;\n  border-top: 1px solid var(--line);\n}\n\n.form-grid {\n  display: grid;\n  min-width: 0;\n  gap: 21px;\n}\n\n.form-row {\n  display: grid;\n  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);\n  gap: 17px;\n}\n\n.form-help {\n  margin-top: 8px;\n  color: var(--muted);\n  font-size: 11px;\n  font-weight: 400;\n  line-height: 1.8;\n  overflow-wrap: anywhere;\n}\n\n.form-error {\n  min-height: 18px;\n  color: var(--red);\n  font-size: 12px;\n  overflow-wrap: anywhere;\n}\n\n.password-wrap {\n  display: flex;\n  align-items: end;\n  gap: 7px;\n  min-width: 0;\n}\n\n.password-wrap input {\n  flex: 1;\n  min-width: 0;\n  margin-top: 9px;\n}\n\n.password-wrap button {\n  flex-shrink: 0;\n  padding: 11px 10px;\n  font-size: 11px;\n}\n\n.node-choice {\n  display: grid;\n  gap: 8px;\n  max-height: 190px;\n  margin-top: 11px;\n  overflow: auto;\n}\n\n.node-choice label {\n  display: flex;\n  align-items: center;\n  gap: 10px;\n  padding: 11px 12px;\n  border: 1px solid #eaeaea;\n  border-radius: 8px;\n  background: #f9f9f9;\n  font-size: 12px;\n  font-weight: 400;\n  overflow-wrap: anywhere;\n}\n\n.node-choice input {\n  flex-shrink: 0;\n  width: 16px;\n  height: 16px;\n  margin: 0;\n  accent-color: var(--accent);\n}\n\n.node-choice small {\n  margin-left: auto;\n  color: var(--muted);\n  white-space: nowrap;\n}\n\n.inline-note {\n  padding: 13px 15px;\n  border: 1px solid #e8e8e8;\n  border-radius: 8px;\n  background: #f6f6f6;\n  color: #808080;\n  font-size: 11px;\n  line-height: 1.9;\n  overflow-wrap: anywhere;\n}\n\n.code-box {\n  padding: 15px;\n  border: 1px dashed #d0d0d0;\n  border-radius: 9px;\n  background: #f9f9f9;\n  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;\n  font-size: 12px;\n  line-height: 1.9;\n  overflow-wrap: anywhere;\n  user-select: all;\n}\n\n.copy-row {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 12px;\n  margin-bottom: 10px;\n  font-size: 12px;\n}\n\n.copy-row button {\n  padding: 7px 10px;\n  font-size: 11px;\n}\n\n.steps {\n  margin: 0;\n  padding-left: 21px;\n  color: #868686;\n  font-size: 12px;\n  line-height: 2.1;\n}\n\n.detail-metrics {\n  display: grid;\n  grid-template-columns: repeat(3, minmax(0, 1fr));\n  gap: 14px;\n  margin-bottom: 27px;\n}\n\n.detail-metrics > div {\n  min-width: 0;\n  padding: 17px;\n  border: 1px solid #ebebeb;\n  border-radius: 10px;\n  background: #f8f8f8;\n}\n\n.detail-metrics span {\n  color: var(--muted);\n  font-size: 10px;\n}\n\n.detail-metrics strong {\n  display: block;\n  margin-top: 10px;\n  color: #606060;\n  font-size: 22px;\n  font-weight: 600;\n  letter-spacing: -.5px;\n  overflow-wrap: anywhere;\n}\n\n.truncate {\n  max-width: 160px;\n  overflow: hidden;\n  text-overflow: ellipsis;\n}\n\n.log-action {\n  color: #7f7f7f;\n  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;\n  font-size: 11px;\n}\n\n.log-detail {\n  min-width: 210px;\n  white-space: normal;\n  line-height: 1.8;\n  overflow-wrap: anywhere;\n}\n\ndialog {\n  width: min(600px, calc(100% - 32px));\n  max-height: 90vh;\n  max-height: 90dvh;\n  padding: 29px;\n  border: 1px solid #e2e2e2;\n  border-radius: 16px;\n  background: #fff;\n  color: var(--ink);\n  box-shadow: 0 24px 100px #33333330;\n}\n\ndialog.large {\n  width: min(880px, calc(100% - 32px));\n}\n\ndialog::backdrop {\n  background: #11182754;\n  backdrop-filter: blur(3px);\n}\n\n.modal-header {\n  display: flex;\n  align-items: flex-start;\n  justify-content: space-between;\n  gap: 18px;\n  margin-bottom: 27px;\n}\n\n.modal-header > div {\n  min-width: 0;\n}\n\n.modal-header h2 {\n  margin-top: 9px;\n  font-size: 21px;\n  overflow-wrap: anywhere;\n}\n\n.icon-button {\n  display: inline-flex;\n  align-items: center;\n  justify-content: center;\n  flex-shrink: 0;\n  width: 32px;\n  height: 32px;\n  padding: 0;\n  border-radius: 8px;\n  background: #f8f8f8;\n  color: #9b9b9b;\n}\n\n.icon-button svg {\n  width: 17px;\n  height: 17px;\n}\n\n.loading {\n  display: flex;\n  align-items: center;\n  justify-content: center;\n  flex-direction: column;\n  gap: 20px;\n  min-height: 100vh;\n  color: var(--muted);\n  font-size: 12px;\n}\n\n#toast {\n  position: fixed;\n  bottom: 28px;\n  left: 50%;\n  z-index: 100;\n  max-width: calc(100% - 32px);\n  padding: 13px 20px;\n  transform: translateX(-50%);\n  border: 1px solid #626262;\n  border-radius: 9px;\n  background: #474747;\n  color: #f8f8f8;\n  box-shadow: 0 8px 30px #3131311f;\n  font-size: 12px;\n  line-height: 1.6;\n  overflow-wrap: anywhere;\n}\n\n#toast.error {\n  border-color: #aa7767;\n  background: #a76a59;\n}\n\n.login-page {\n  display: grid;\n  grid-template-columns: 1.05fr 1fr;\n  min-height: 100vh;\n  background: #fff;\n}\n\n.login-story {\n  position: relative;\n  display: flex;\n  flex-direction: column;\n  overflow: hidden;\n  padding: 49px 65px;\n  border-right: 1px solid #e5e5e5;\n  background: #ffffff;\n}\n\n.login-story:after {\n  position: absolute;\n  right: -150px;\n  bottom: -220px;\n  width: 520px;\n  height: 520px;\n  border: 1px solid #e3e3e3;\n  border-radius: 50%;\n  box-shadow: 0 0 0 65px #ebebeb66, 0 0 0 130px #eeeeee66;\n  content: "";\n  pointer-events: none;\n}\n\n.login-story .brand {\n  position: relative;\n  z-index: 1;\n}\n\n.login-story .brand-mark {\n  border-color: #dbdbdb;\n  background: #ececec;\n}\n\n.story-copy {\n  position: relative;\n  z-index: 1;\n  margin: auto 0;\n  padding: 80px 0;\n}\n\n.story-copy > .eyebrow {\n  color: #919191;\n  font-size: 10px;\n}\n\n.story-copy h1 {\n  margin: 27px 0 24px;\n  color: #4c4c4c;\n  font-size: clamp(36px, 3.5vw, 54px);\n  font-weight: 550;\n  letter-spacing: -1.8px;\n  line-height: 1.45;\n}\n\n.story-copy p {\n  color: #959595;\n  font-size: 14px;\n  line-height: 2;\n}\n\n.story-grid {\n  display: grid;\n  grid-template-columns: 1fr 1fr;\n  gap: 18px 24px;\n  max-width: 330px;\n  margin-top: 42px;\n  color: #8a8a8a;\n  font-size: 11px;\n}\n\n.story-grid span:before {\n  display: inline-block;\n  width: 4px;\n  height: 4px;\n  margin: 0 10px 2px 0;\n  border-radius: 50%;\n  background: #a4a4a4;\n  content: "";\n}\n\n.story-foot {\n  position: relative;\n  z-index: 1;\n  color: #a4a4a4;\n  font-size: 9px;\n  letter-spacing: 2px;\n}\n\n.login-side {\n  display: flex;\n  align-items: center;\n  justify-content: center;\n  padding: 60px;\n}\n\n.login-card {\n  width: 100%;\n  max-width: 350px;\n}\n\n.login-card > .eyebrow {\n  font-size: 9px;\n  letter-spacing: 2.5px;\n}\n\n.login-card h2 {\n  margin: 17px 0 9px;\n  color: #444444;\n  font-size: 31px;\n  font-weight: 600;\n}\n\n.login-card > p.muted {\n  margin-bottom: 37px;\n  font-size: 12px;\n}\n\n.login-card label {\n  margin-top: 24px;\n  color: #7a7a7a;\n  font-size: 11px;\n}\n\n.login-card input {\n  padding: 14px;\n  border-color: #e4e4e4;\n  background: #fdfdfd;\n  font-size: 12px;\n}\n\n.login-card .primary {\n  display: flex;\n  justify-content: space-between;\n  margin-top: 12px;\n  padding: 14px 16px;\n  font-size: 12px;\n}\n\n.login-card .primary span {\n  font-size: 16px;\n  line-height: 1;\n}\n\n.login-card .form-error {\n  margin-top: 10px;\n}\n\n.login-note {\n  margin-top: 24px;\n  color: #a9a9a9;\n  font-size: 10px;\n  line-height: 1.9;\n}\n\n@media (min-width: 1600px) {\n  .workspace {\n    padding-top: 48px;\n  }\n\n  .card {\n    padding: 27px;\n  }\n\n  .table-card {\n    padding: 0;\n  }\n\n  .metric-value {\n    font-size: 37px;\n  }\n\n  .chart {\n    height: auto;\n  }\n\n}\n\n@media (max-width: 1200px) {\n  .workspace {\n    padding: 33px 28px 20px;\n  }\n\n  .topbar {\n    padding: 0 28px;\n  }\n\n  .cards {\n    gap: 13px;\n  }\n\n  .card {\n    padding: 20px;\n  }\n\n  .table-card {\n    padding: 0;\n  }\n\n  .section-grid {\n    grid-template-columns: minmax(0, 1.5fr) minmax(240px, 1fr);\n    gap: 18px;\n  }\n\n  .login-story {\n    padding: 42px;\n  }\n\n  .login-side {\n    padding: 42px;\n  }\n\n}\n\n@media (max-width: 1050px) {\n  .cards {\n    grid-template-columns: repeat(2, minmax(0, 1fr));\n  }\n\n  .metric-value {\n    font-size: 31px;\n  }\n\n  .section-grid {\n    grid-template-columns: 1fr;\n  }\n\n  .settings-grid {\n    grid-template-columns: 1fr;\n  }\n\n  .page-head {\n    align-items: flex-start;\n    gap: 18px;\n  }\n\n  .page-actions {\n    padding-top: 7px;\n  }\n\n  .page-actions button {\n    padding: 9px 12px;\n    font-size: 11px;\n  }\n\n  #clock {\n    display: none;\n  }\n\n}\n\n@media (max-width: 900px) {\n  .sidebar {\n    width: 90px;\n    padding: 28px 11px;\n  }\n\n  .sidebar .brand {\n    margin: 0 auto;\n  }\n\n  .sidebar .brand > span:last-child, .nav-heading, .sidebar-bottom {\n    display: none;\n  }\n\n  .sidebar nav {\n    margin-top: 38px;\n  }\n\n  .nav-item {\n    flex-direction: column;\n    justify-content: center;\n    gap: 8px;\n    margin: 8px 0;\n    padding: 12px 4px;\n    font-size: 10px;\n  }\n\n  .nav-item svg {\n    width: 20px;\n    height: 20px;\n  }\n\n  .main {\n    width: calc(100% - 90px);\n    margin-left: 90px;\n  }\n\n  .login-story {\n    padding: 34px;\n  }\n\n  .login-side {\n    padding: 34px;\n  }\n\n  .story-grid {\n    gap: 17px 13px;\n    font-size: 10px;\n  }\n\n  .story-foot {\n    font-size: 8px;\n    letter-spacing: 1.4px;\n  }\n\n}\n\n@media (max-width: 640px) {\n  .app {\n    display: block;\n  }\n\n  .sidebar {\n    position: sticky;\n    top: 0;\n    width: 100%;\n    padding: 7px 10px;\n    border-right: 0;\n    border-bottom: 1px solid var(--line);\n    background: #fffffff5;\n    backdrop-filter: blur(12px);\n  }\n\n  .sidebar .brand {\n    display: none;\n  }\n\n  .sidebar nav {\n    display: grid;\n    grid-template-columns: repeat(7, minmax(0, 1fr));\n    gap: 5px;\n    margin: 0;\n  }\n\n  .nav-item {\n    width: 100%;\n    margin: 0;\n    padding: 8px 2px;\n    gap: 6px;\n    border-radius: 7px;\n    font-size: 10px;\n  }\n\n  .nav-item svg {\n    width: 18px;\n    height: 18px;\n  }\n\n  .main {\n    width: 100%;\n    margin-left: 0;\n  }\n\n  .topbar {\n    height: 55px;\n    padding: 0 19px;\n    gap: 12px;\n    font-size: 10px;\n  }\n\n  .breadcrumb-slash {\n    margin: 0 10px;\n  }\n\n  .top-actions {\n    gap: 7px;\n  }\n\n  .account {\n    max-width: 105px;\n    padding: 5px 8px;\n    font-size: 10px;\n  }\n\n  .top-actions .text-button {\n    padding: 7px 5px;\n    font-size: 10px;\n  }\n\n  .workspace {\n    padding: 26px 18px 14px;\n  }\n\n  .page-head {\n    flex-wrap: wrap;\n    gap: 16px;\n    margin-bottom: 25px;\n  }\n\n  .page-head h1 {\n    margin: 9px 0 7px;\n    font-size: 27px;\n  }\n\n  .page-head p {\n    font-size: 11px;\n  }\n\n  .page-actions {\n    width: 100%;\n    padding-top: 0;\n  }\n\n  .page-actions button {\n    padding: 9px 13px;\n  }\n\n  .cards {\n    gap: 11px;\n    margin-bottom: 18px;\n  }\n\n  .card {\n    padding: 18px;\n    border-radius: 11px;\n  }\n\n  .table-card {\n    padding: 0;\n  }\n\n  .cards > .card {\n    padding: 16px;\n  }\n\n  .metric-title {\n    font-size: 10px;\n  }\n\n  .metric-icon {\n    width: 24px;\n    height: 24px;\n    border-radius: 7px;\n    font-size: 14px;\n  }\n\n  .metric-value {\n    margin: 17px 0 13px;\n    font-size: 25px;\n    letter-spacing: -1px;\n  }\n\n  .metric-value small {\n    margin-left: 4px;\n    font-size: 10px;\n  }\n\n  .metric-note {\n    font-size: 9px;\n  }\n\n  .section-grid {\n    gap: 17px;\n    margin-bottom: 20px;\n  }\n\n  .card-head {\n    gap: 10px;\n  }\n\n  .card-head h3 {\n    font-size: 14px;\n  }\n\n  .card-head p {\n    font-size: 10px;\n  }\n\n  .chart {\n    height: auto;\n  }\n\n  .chart-labels {\n    font-size: 8px;\n  }\n\n  .chart-legend {\n    gap: 5px;\n    font-size: 9px;\n  }\n\n  .mini-stat {\n    padding: 15px 0;\n  }\n\n  .section-header {\n    margin-top: 25px;\n  }\n\n  .section-header h3 {\n    font-size: 14px;\n  }\n\n  td, th {\n    padding: 15px 17px;\n  }\n\n  .filter-bar {\n    flex-direction: column;\n    align-items: flex-start;\n    gap: 14px;\n  }\n\n  .search-label {\n    width: 100%;\n  }\n\n  .page-footer {\n    flex-wrap: wrap;\n    gap: 5px 16px;\n    margin-top: 22px;\n    font-size: 9px;\n  }\n\n  .node-grid {\n    grid-template-columns: minmax(0, 1fr);\n    gap: 16px;\n  }\n\n  .node-buttons {\n    gap: 6px;\n  }\n\n  .node-buttons button {\n    padding: 8px 9px;\n  }\n\n  .form-row {\n    grid-template-columns: minmax(0, 1fr);\n  }\n\n  .detail-metrics {\n    gap: 8px;\n  }\n\n  .detail-metrics > div {\n    padding: 12px 10px;\n  }\n\n  .detail-metrics span {\n    font-size: 9px;\n  }\n\n  .detail-metrics strong {\n    font-size: clamp(12px, 3.5vw, 16px);\n    letter-spacing: -.4px;\n    white-space: nowrap;\n  }\n\n  dialog {\n    padding: 22px;\n    border-radius: 12px;\n  }\n\n  .modal-header h2 {\n    font-size: 19px;\n  }\n\n  .modal-header .eyebrow {\n    font-size: 8px;\n    letter-spacing: 1.4px;\n  }\n\n  .form-footer {\n    gap: 7px;\n  }\n\n  .form-footer button {\n    padding: 9px 12px;\n    font-size: 11px;\n  }\n\n  .login-page {\n    display: block;\n    background: #fafafa;\n  }\n\n  .login-story {\n    min-height: 190px;\n    padding: 25px 27px;\n    border-right: 0;\n    border-bottom: 1px solid #e5e5e5;\n  }\n\n  .login-story .brand {\n    font-size: 20px;\n  }\n\n  .login-story .brand b {\n    font-size: 7px;\n  }\n\n  .login-story .brand-mark {\n    width: 35px;\n    height: 37px;\n  }\n\n  .story-copy {\n    margin: 25px 0 0;\n    padding: 0;\n  }\n\n  .story-copy h1 {\n    margin: 0;\n    font-size: 25px;\n    line-height: 1.5;\n    letter-spacing: -.8px;\n  }\n\n  .story-copy h1 br {\n    display: none;\n  }\n\n  .story-copy > .eyebrow, .story-copy p, .story-grid, .story-foot {\n    display: none;\n  }\n\n  .login-side {\n    padding: 34px 24px 40px;\n  }\n\n  .login-card {\n    max-width: 390px;\n    padding: 27px 25px;\n    border: 1px solid #e6e6e6;\n    border-radius: 14px;\n    background: #fff;\n  }\n\n  .login-card h2 {\n    font-size: 27px;\n  }\n\n  .login-card > p.muted {\n    margin-bottom: 26px;\n  }\n\n  .login-card label {\n    margin-top: 21px;\n  }\n\n  .login-note {\n    margin-top: 21px;\n  }\n\n}\n\n@media (prefers-reduced-motion: reduce) {\n  *, *::before, *::after {\n    animation: none !important;\n    transition: none !important;\n    scroll-behavior: auto !important;\n  }\n\n}\n\n/* White surfaces with restrained accents; traffic directions remain distinct. */\n:root { --upload: #2563eb; --download: #64748b; }\n.brand-mark { width: 40px; height: 40px; border: 0; border-radius: 0; background: transparent; }\n.brand-mark img { display: block; width: 100%; height: 100%; }\n.login-page { grid-template-columns: minmax(0, 1fr); place-items: center; padding: 32px 20px; }\n.login-side { width: min(100%, 380px); padding: 0; }\n.login-card { width: 100%; max-width: none; }\n.login-card .brand { margin-bottom: 30px; }\n.login-card h2 { margin: 0 0 24px; }\n.modal-header h2 { margin-top: 0; }\n.page-footer { justify-content: flex-end; }\n.detail-metrics .traffic-up { color: var(--upload); }\n.detail-metrics .traffic-down { color: var(--download); }\n.metric-primary .metric-icon { background: #f8fafc; color: var(--accent); }\n.main, .workspace, .login-page, .login-story, .login-side { background: #fff; }\n.card { box-shadow: 0 2px 12px #11182704; }\n.month-picker { display: flex; align-items: center; gap: 10px; white-space: nowrap; color: var(--muted); font-weight: 500; }\n.month-picker select { width: auto; min-width: 164px; margin: 0; background: #fff; font-size: 12px; color: var(--ink); }\n.table-heading { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 20px 22px; border-bottom: 1px solid var(--line); }\n.table-heading p, .table-heading span { font-size: 11px; color: var(--muted); }\n.table-heading p { margin-top: 5px; }\n.traffic-up { color: var(--upload); }\n.traffic-down { color: var(--download); }\n.traffic-number { font-variant-numeric: tabular-nums; white-space: nowrap; }\n.period-caption { margin: 12px 2px 0; color: var(--muted); font-size: 11px; line-height: 1.8; }\n.is-loading { opacity: .5; pointer-events: none; }\n.traffic-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 20px; }\n.traffic-toolbar p { font-size: 11px; color: var(--muted); margin-top: 5px; }\n.traffic-legend { display: flex; gap: 16px; align-items: center; font-size: 11px; color: var(--muted); }\n.traffic-legend span { display: inline-flex; align-items: center; gap: 6px; }\n.traffic-legend i { display: inline-block; width: 15px; height: 3px; border-radius: 2px; background: var(--upload); }\n.traffic-legend .download i { background: var(--download); }\n#traffic-status { margin-bottom: 12px; font-size: 12px; }\n@media (max-width: 900px) {\n  .filter-bar { flex-wrap: wrap; }\n}\n@media (max-width: 640px) {\n  .month-picker { width: 100%; justify-content: space-between; }\n  .month-picker select { flex: 1; max-width: 210px; }\n  .table-heading { padding: 17px 15px; align-items: flex-start; }\n  .traffic-toolbar { align-items: stretch; flex-direction: column; }\n  .users-table, .users-table tbody { display: block; width: 100%; }\n  .users-table thead { display: none; }\n  .users-table tbody tr { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; padding: 18px 15px; border-bottom: 1px solid var(--line); }\n  .users-table tbody tr:last-child { border-bottom: 0; }\n  .users-table td { display: block; padding: 0; border: 0; min-width: 0; white-space: normal; }\n  .users-table td:nth-child(-n+3), .users-table td:last-child { grid-column: 1 / -1; }\n  .users-table td[data-label] { padding: 10px 0; font-size: 12px; font-variant-numeric: tabular-nums; }\n  .users-table td[data-label]::before { content: attr(data-label); display: block; margin-bottom: 7px; color: var(--muted); font-size: 10px; font-weight: 400; }\n  .users-table .node-tags { max-width: none; }\n  .users-table .table-actions { justify-content: flex-end; border-top: 1px solid var(--line); padding-top: 8px; }\n}\n\n/* Compact light theme. Keep data surfaces white; use color for hierarchy. */\n:root {\n  --bg: #f2f5fa;\n  --panel: #ffffff;\n  --ink: #20304a;\n  --muted: #697b94;\n  --line: #dfe6f0;\n  --accent: #3164df;\n  --accent-soft: #eaf0ff;\n  --green: #16846b;\n  --amber: #a46b16;\n  --red: #b94d5c;\n  --radius: 10px;\n  --upload: #3164df;\n  --download: #138797;\n}\n.main, .workspace { background: var(--bg); }\n.sidebar { width: 208px; padding: 24px 14px 18px; background: #f8faff; }\n.sidebar .brand { margin-left: 6px; }\n.brand { gap: 9px; font-size: 21px; }\n.brand-mark { width: 34px; height: 34px; }\n.nav-heading { margin: 30px 12px 10px; color: #8593aa; }\n.nav-item { padding: 10px 12px; margin: 4px 0; gap: 10px; color: #60738f; }\n.nav-item:hover { background: #edf2fc; }\n.nav-item.active { background: #e4edff; border-color: #d5e2ff; color: #2455ca; box-shadow: inset 3px 0 #3164df; }\n.sidebar-bottom { padding: 16px 10px 0; }\n.connected i { background: var(--green); box-shadow: 0 0 0 3px #e0f4ec; }\n.sidebar-origin { margin: 8px 0 10px; }\n.sidebar-version { padding-top: 10px; letter-spacing: 0; }\n.main { width: calc(100% - 208px); margin-left: 208px; }\n.topbar { height: 52px; padding: 0 24px; background: #ffffffd9; }\n.top-actions { gap: 12px; }\n.account { padding: 4px 9px; background: #eef3fc; border-color: #dfe7f5; color: #577097; }\n.workspace { max-width: 1600px; padding: 22px 24px 14px; }\n.page-head { gap: 16px; margin-bottom: 18px; align-items: center; }\n.page-head h1 { margin: 0; font-size: 24px; letter-spacing: -.6px; }\n.page-actions { gap: 7px; padding-top: 0; }\nbutton, .page-actions button { padding: 7px 11px; min-height: 32px; font-size: 12px; border-radius: 7px; }\nbutton:hover { background: #eef3fc; border-color: #cbd8ed; }\n.primary { box-shadow: 0 2px 4px #3164df18; }\ninput, select { padding: 7px 10px; min-height: 34px; border-color: #d9e2ef; border-radius: 7px; font-size: 13px; }\nlabel > input, label > select, .password-wrap input { margin-top: 6px; }\n.checkbox-label input, .node-choice input { min-height: 0; }\n.filter-bar { gap: 14px; margin-bottom: 12px; }\n.search-label { width: min(280px, 100%); }\n.search-label input { padding: 7px 10px 7px 33px; }\n.search-label svg { top: 9px; left: 11px; width: 15px; height: 15px; color: #8192ac; }\n.month-picker { gap: 8px; }\n.month-picker select { min-width: 154px; }\n.notice { padding: 8px 12px; margin-bottom: 14px; border-radius: 7px; line-height: 1.6; background: #fff7e8; border-color: #f0dfb9; color: #96691f; }\n.cards { gap: 12px; margin-bottom: 16px; }\n.card { padding: 16px; border-color: var(--line); box-shadow: 0 2px 5px #24416b04; }\n.table-card { padding: 0; }\n.metric-title { color: #657993; font-size: 12px; }\n.metric-value { margin: 10px 0 8px; color: var(--ink); font-size: 28px; letter-spacing: -.8px; }\n.metric-icon { width: 26px; height: 26px; border: 0; background: #eaf0ff; color: #3164df; border-radius: 7px; }\n.metric-note { color: #72829a; }\n.metric-primary { background: linear-gradient(120deg, #315fdb, #447bed); border-color: #3868df; }\n.metric-primary .metric-title, .metric-primary .metric-note { color: #e2ebff; }\n.metric-primary .metric-value { color: #fff; }\n.metric-primary .metric-icon { background: #ffffff24; color: #fff; border: 0; }\n.cards > .card:nth-child(3) .metric-icon { background: #e4f5ee; color: #16846b; }\n.cards > .card:nth-child(4) .metric-icon { background: #e8f4f8; color: #138797; }\n.section-grid { gap: 16px; margin-bottom: 16px; }\n.card-head { margin-bottom: 12px; gap: 12px; }\n.card-head h3, .section-header h3, .table-heading h3 { font-size: 14px; }\n.card-head p { margin-top: 4px; }\n.chart-summary { margin-bottom: 10px; }\n.chart-summary strong { font-size: 23px; }\n.chart-labels { margin-top: 7px; color: #8393aa; }\n.mini-stat { padding: 12px 0; border-color: #e9eef6; }\n.mini-stat strong { font-size: 17px; color: #304969; }\n.section-header { margin: 18px 0 10px; }\n.table-heading { padding: 12px 16px; gap: 12px; background: linear-gradient(100deg, #f2f6ff, #fafcff); }\nth { padding: 10px 14px; background: #f5f8fd; color: #61738e; font-size: 11px; font-weight: 600; }\ntd { padding: 11px 14px; color: #51637e; border-color: #eaf0f7; }\ntbody tr:nth-child(even) { background: #fbfcff; }\ntbody tr:hover { background: #f0f5ff; }\n.cell-title { margin-bottom: 3px; color: #2c3d57; font-size: 13px; }\n.cell-sub { color: #8b9ab0; }\n.avatar { width: 30px; height: 30px; border-radius: 8px; background: #eaf0ff; border-color: #dce6fc; color: #426bc7; }\n.user-cell { gap: 9px; }\n.badge { padding: 3px 6px; background: #eaf7f1; color: #26806b; border-color: #d6ecdf; }\n.badge:before { background: currentColor; }\n.badge.gray { color: #768399; background: #f0f3f8; border-color: #e2e7ef; }\n.badge.amber { color: #9e701f; background: #fff6df; border-color: #f1e3ba; }\n.badge.red { color: #b45260; background: #fff0f1; border-color: #f2dce0; }\n.badge.blue { color: #416ec9; background: #edf3ff; border-color: #dae6fc; }\n.node-tags { gap: 4px; max-width: 250px; }\n.tag { padding: 3px 6px; background: #f0f4fc; border-color: #e3eaf6; color: #6981a5; }\n.table-actions { gap: 3px; }\n.table-actions button { min-height: 28px; padding: 5px 7px; color: #516b95; }\n.table-actions button.red { color: #b45260; }\n.table-actions button:hover { background: #e4edff; }\n.page-footer { margin-top: 12px; padding: 6px 0 0; color: #8898b0; }\n.node-grid { gap: 14px; grid-template-columns: repeat(auto-fill, minmax(min(270px, 100%), 1fr)); }\n.node-card .card-head { margin-bottom: 12px; }\n.node-name { font-size: 15px; color: #304969; }\n.node-id { margin-top: 4px; }\n.node-metrics { margin: 14px 0; gap: 12px; padding: 10px 12px; background: #f2f6fd; border-radius: 7px; }\n.node-metrics strong { margin-top: 5px; font-size: 20px; color: #365c99; }\n.node-line { margin: 8px 0; gap: 12px; }\n.node-buttons { margin-top: 12px; padding-top: 12px; gap: 6px; }\n.node-buttons button { padding: 6px 9px; }\n.node-error { padding: 8px 10px; margin-top: 10px; }\n.settings-grid { gap: 16px; }\n.settings-grid form, .form-grid { gap: 13px; }\n.settings-grid .card-head { margin-bottom: 16px; }\n.form-row { gap: 12px; }\n.form-footer { padding-top: 12px; margin-top: 4px; gap: 7px; }\n.form-help { margin-top: 6px; line-height: 1.6; }\n.password-wrap button { min-height: 34px; padding: 7px 10px; }\n.node-choice { margin-top: 8px; gap: 6px; }\n.node-choice label { padding: 8px 10px; background: #f5f8fd; border-color: #e0e8f4; }\n.inline-note { padding: 9px 12px; background: #f0f5ff; border-color: #dfe8fa; color: #6680a6; line-height: 1.65; }\n.code-box { padding: 11px; background: #f3f7ff; border-color: #cad9f3; }\ndialog { width: min(540px, calc(100% - 32px)); padding: 20px; border-radius: 12px; border-color: #dce5f3; }\ndialog.large { width: min(800px, calc(100% - 32px)); }\n.modal-header { margin-bottom: 18px; gap: 12px; }\n.modal-header h2 { margin: 0; font-size: 19px; }\n.icon-button { width: 30px; height: 30px; min-height: 30px; padding: 0; background: #eef3fc; }\n.traffic-toolbar { margin-bottom: 14px; gap: 12px; }\n.detail-metrics { gap: 10px; margin-bottom: 18px; }\n.detail-metrics > div { padding: 11px 13px; background: #f0f5ff; border-color: #dce7fb; border-radius: 8px; }\n.detail-metrics > div:nth-child(2) { background: #eef8fa; border-color: #d8ecef; }\n.detail-metrics > div:nth-child(3) { background: #f4f6fb; border-color: #e2e7f1; }\n.detail-metrics strong { margin-top: 6px; font-size: 20px; }\n.empty { padding: 30px 16px; }\n.login-page { background: radial-gradient(ellipse at 50% 20%, #e8efff, #f3f6fb 65%); }\n.login-side { width: min(100%, 390px); background: transparent; }\n.login-card { padding: 28px; background: #fff; border: 1px solid #dfe7f4; border-radius: 14px; box-shadow: 0 12px 45px #345a9810; }\n.login-card .brand { margin-bottom: 22px; }\n.login-card h2 { margin-bottom: 18px; font-size: 23px; }\n.login-card label { margin-top: 16px; }\n.login-card input { padding: 9px 11px; min-height: 38px; }\n.login-card .primary { justify-content: center; margin-top: 18px; padding: 9px 12px; min-height: 38px; }\n.login-note { margin-top: 18px; }\n@media (max-width: 1100px) and (min-width: 901px) {\n  .workspace { padding: 20px 18px 12px; }\n  .topbar { padding: 0 18px; }\n}\n@media (max-width: 900px) and (min-width: 641px) {\n  .sidebar { width: 74px; padding: 20px 8px; }\n  .sidebar nav { margin-top: 24px; }\n  .nav-item { padding: 10px 3px; gap: 6px; font-size: 10px; }\n  .main { width: calc(100% - 74px); margin-left: 74px; }\n  .workspace { padding: 18px; }\n  .topbar { padding: 0 18px; }\n}\n@media (max-width: 640px) {\n  .sidebar { width: 100%; padding: 5px 8px; background: #f8fafff5; }\n  .sidebar nav { margin: 0; }\n  .nav-item { padding: 7px 2px; margin: 0; gap: 5px; font-size: 10px; }\n  .nav-item.active { box-shadow: inset 0 -2px #3164df; }\n  .main { width: 100%; margin-left: 0; }\n  .topbar { height: 44px; padding: 0 14px; }\n  .top-actions { gap: 6px; }\n  .workspace { padding: 16px 12px 12px; }\n  .page-head { flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }\n  .page-head h1 { font-size: 22px; }\n  .page-actions { width: auto; }\n  .page-actions button { padding: 7px 10px; font-size: 11px; min-height: 36px; }\n  input, select { min-height: 38px; }\n  .search-label, .month-picker { width: 100%; }\n  .search-label svg { top: 11px; }\n  .filter-bar { gap: 10px; }\n  .notice { padding: 8px 10px; font-size: 11px; }\n  .cards, .section-grid { gap: 10px; margin-bottom: 12px; }\n  .card { padding: 12px; }\n  .table-card { padding: 0; }\n  .metric-title { font-size: 11px; }\n  .metric-value { font-size: 24px; margin: 9px 0 6px; }\n  .metric-note { font-size: 10px; }\n  .metric-icon { width: 23px; height: 23px; }\n  .table-heading { padding: 10px 12px; }\n  .users-table tbody tr { gap: 7px; padding: 12px; }\n  .users-table td { padding: 0; }\n  .users-table td[data-label] { padding: 6px 0; }\n  .users-table td[data-label]::before { margin-bottom: 4px; }\n  .users-table .table-actions { padding-top: 6px; }\n  .table-actions button { min-height: 36px; padding: 7px 10px; }\n  .node-grid { gap: 12px; }\n  .node-buttons button, .form-footer button { min-height: 36px; }\n  .node-line { font-size: 12px; }\n  dialog { padding: 16px; max-height: 92dvh; }\n  .modal-header h2 { font-size: 18px; }\n  .detail-metrics { gap: 7px; }\n  .detail-metrics > div { padding: 10px 8px; }\n  .detail-metrics strong { font-size: 15px; }\n  .traffic-toolbar { gap: 10px; }\n  .login-card { padding: 24px; }\n}\n\n.metric-directions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-top: 8px; font-size: 10px; }\n.metric-directions > span { display: flex; flex-direction: column; gap: 3px; min-width: 0; }\n.metric-directions strong { font-size: 12px; font-weight: 600; letter-spacing: 0; white-space: nowrap; }\n.metric-primary .metric-directions > span { color: #e2ebff; }\n.metric-primary .metric-directions strong { color: #fff; }\n.mini-stat.monthly-stat { display: block; }\n.monthly-summary { display: flex; align-items: center; justify-content: space-between; gap: 10px; }\n.monthly-stat .metric-directions strong { font-size: 12px; color: inherit; }\n.traffic-legend { flex-wrap: wrap; gap: 6px 14px; }\n@media (max-width: 640px) {\n  .metric-directions { gap: 5px; }\n  .metric-directions strong { font-size: 11px; }\n}\n\n.subscription-summary { display:flex; justify-content:space-between; gap:12px; margin-bottom:12px; color:var(--muted); font-size:12px; }\n.subscription-link .table-actions { align-items:center; gap:10px; }\n.subscription-link .code-box { padding:9px 11px; font-size:11px; line-height:1.65; }\n.subscription-link .copy-row { margin-bottom:6px; }\n.subscription-download-row { display:flex; align-items:center; gap:10px; margin-top:12px; }\n.subscription-download-row label { color:var(--muted); font-size:11px; font-weight:400; }\n.subscription-download-row select { width:auto; min-width:0; flex:1; max-width:190px; }\n.subscription-download-row a { margin-left:auto; }\n.subscription-settings { margin-top:16px; padding-top:14px; border-top:1px solid var(--line); }\n.subscription-settings .form-footer { justify-content:space-between; flex-wrap:wrap; }\n.subscription-templates { margin-top:16px; }\n.subscription-templates textarea { display:block; width:100%; min-width:0; min-height:154px; margin-top:6px; padding:10px 12px; border:1px solid #d9e2ef; border-radius:7px; background:#fff; color:var(--ink); font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11px; font-weight:400; line-height:1.7; resize:vertical; }\n.subscription-templates textarea:focus { outline:3px solid #2563eb14; border-color:#8aaef0; }\n.subscription-templates summary { cursor:pointer; font-size:13px; font-weight:600; }\n.subscription-templates form { margin-top:14px; }\n.subscriptions-table td { padding-top:12px; padding-bottom:12px; }\n@media (max-width:640px) {\n  #subscription-list .table-scroll { overflow:visible; }\n  .subscriptions-table, .subscriptions-table tbody { display:block; width:100%; white-space:normal; }\n  .subscriptions-table thead { display:none; }\n  .subscriptions-table tbody tr { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:7px 12px; padding:12px; border-bottom:1px solid var(--line); }\n  .subscriptions-table tbody tr:last-child { border-bottom:0; }\n  .subscriptions-table td { display:block; min-width:0; margin:0; padding:0; border:0; white-space:normal; overflow-wrap:anywhere; font-size:12px; }\n  .subscriptions-table td:first-child { grid-column:1; grid-row:1; align-self:center; font-size:14px; }\n  .subscriptions-table td:nth-child(5) { grid-column:2; grid-row:1; justify-self:end; }\n  .subscriptions-table td:nth-child(2) { grid-column:1 / -1; grid-row:2; }\n  .subscriptions-table td:nth-child(3) { grid-column:1; grid-row:3; }\n  .subscriptions-table td:nth-child(4) { grid-column:2; grid-row:3; font-size:11px; }\n  .subscriptions-table td[data-label]::before { content:attr(data-label); display:block; margin-bottom:3px; color:var(--muted); font-size:10px; font-weight:400; }\n  .subscriptions-table td:nth-child(2)::before { display:inline; margin-right:7px; }\n  .subscriptions-table td:last-child { grid-column:1 / -1; grid-row:4; padding-top:7px; border-top:1px solid var(--line); }\n  .subscriptions-table .table-actions { justify-content:flex-end; }\n  .subscriptions-table .table-actions button { min-height:34px; }\n}\n\n.activity-filters {display:flex;align-items:end;gap:10px;margin-bottom:16px;flex-wrap:wrap}\n.activity-filters label {margin:0;min-width:130px;flex:1;font-size:12px;color:var(--muted);gap:5px;display:flex;flex-direction:column}\n.activity-filters select,.activity-filters input {min-height:36px;width:100%;font-size:13px}\n.activity-filters .activity-search {flex:1.4}\n.activity-filters button {min-height:36px}\n.activity-metrics .card {padding:16px 18px;min-height:100px}\n.activity-metrics .metric-value {font-size:28px;margin-top:8px}\n.activity-last {font-size:16px;font-weight:650;margin-top:18px;font-variant-numeric:tabular-nums}\n.activity-health {padding:10px 14px;background:#fffbeb;border:1px solid #fde6a0;border-radius:10px;margin-bottom:14px;font-size:12px;color:#8c611c}\n.activity-health>div {display:flex;gap:12px;line-height:1.8;flex-wrap:wrap}\n.activity-health strong {min-width:110px}\n.activity-chart {margin-bottom:16px}\n.activity-chart .card-head {display:flex;justify-content:space-between}\n.activity-bars {display:flex;gap:3px;height:110px;align-items:stretch;padding-top:8px}\n.activity-bar {flex:1;display:flex;align-items:end;background:#f6f9fe;border-radius:4px;min-width:2px}\n.activity-bar svg {display:block;width:100%;height:100%}\n.activity-metrics .metric-value.red {color:#b45260}\n.activity-chart-axis {display:flex;justify-content:space-between;font-size:11px;color:var(--muted);margin-top:8px}\n.activity-rankings {display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}\n.activity-ranking {padding:16px 18px}\n.activity-ranking .card-head {margin-bottom:8px}\n.activity-rank-row {display:flex;align-items:center;gap:10px;padding:6px 0;font-size:12px}\n.activity-rank-row>.mono {flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.activity-rank-index {color:#94a3b8;width:14px;font-size:11px}\n.activity-rank-row strong {font-variant-numeric:tabular-nums;color:#4672d9}\n.activity-no-data {padding:16px 0;font-size:12px}\n.activity-table {min-width:850px}\n.activity-table td {padding-top:10px;padding-bottom:10px;vertical-align:top}\n.activity-table td:first-child {white-space:nowrap;font-size:12px}\n.activity-table .mono {font-size:12px}\n.activity-target {max-width:350px}\n.activity-target>.mono {overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:330px}\n.activity-message {overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:330px}\n.activity-pagination {padding:10px 16px;display:flex;align-items:center;justify-content:space-between;border-top:1px solid var(--line)}\n.activity-pagination>div {display:flex;gap:6px}\n.activity-pagination button {font-size:12px;padding:5px 10px}\n@media(max-width:700px){.activity-rankings{grid-template-columns:1fr;gap:10px}.activity-filters label{min-width:calc(50% - 10px)}.activity-filters .activity-search{flex-basis:70%;min-width:0}.activity-metrics .card{min-height:90px;padding:12px}.activity-metrics .metric-value{font-size:24px}.activity-last{font-size:13px}}\n\n'

JS = '\'use strict\';\n\nconst $ = id => document.getElementById(id);\nconst esc = value => String(value ?? \'\').replace(/[&<>"\']/g, c => ({\n  \'&\': \'&amp;\',\n  \'<\': \'&lt;\',\n  \'>\': \'&gt;\',\n  \'"\': \'&quot;\',\n  "\'": \'&#39;\',\n}[c]));\n\nconst state = {\n  activity: null,\n  activityFilter: { user_id: \'\', node_id: \'\', days: 7, q: \'\' },\n  view: \'overview\',\n  session: null,\n  users: [],\n  nodes: [],\n  subscriptions: [],\n  overview: null,\n  chart: null,\n  logs: [],\n  settings: { timezone_offset: 480, activity_retention_days: 30 },\n  settingsLoaded: false,\n  settingsDirty: false,\n  activityRetentionDirty: false,\n  templatesDirty: false,\n  updateInfo: null,\n  userMonth: \'\',\n  userPeriod: null,\n  trafficTask: null,\n  trafficUser: null,\n  subscriptionTask: null,\n  syncFollowup: null,\n  epoch: 0,\n  refreshTask: null,\n  requests: new Set(),\n  toast: null,\n};\n\nconst REFRESH_MS = 15000;\nconst REQUEST_TIMEOUT_MS = 15000;\n\nconst views = {\n  overview: [\'运行总览\', \'总览\'],\n  users: [\'用户管理\', \'用户管理\'],\n  nodes: [\'服务器\', \'服务器\'],\n  subscriptions: [\'订阅\', \'订阅\'],\n  activity: [\'行为分析\', \'行为分析\'],\n  logs: [\'操作记录\', \'操作记录\'],\n  settings: [\'设置\', \'设置\'],\n};\n\nfunction bytes(value) {\n  let n = Number(value || 0);\n  if (!Number.isFinite(n)) return \'—\';\n  const units = [\'B\', \'KiB\', \'MiB\', \'GiB\', \'TiB\', \'PiB\'];\n  let i = 0;\n  while (n >= 1024 && i < units.length - 1) {\n    n /= 1024;\n    i++;\n  }\n  return (i ? n.toFixed(n >= 100 ? 1 : 2) : Math.round(n)) + \' \' + units[i];\n}\n\nfunction stamp(value) {\n  if (!value) return \'尚未上报\';\n  const shifted = Number(value) * 1000 + Number(state.settings.timezone_offset || 0) * 60000;\n  return new Date(shifted).toISOString().slice(0, 19).replace(\'T\', \' \');\n}\n\nfunction relative(value) {\n  if (!value) return \'尚未上报\';\n  const s = Math.max(0, Math.floor(Date.now() / 1000 - Number(value)));\n  if (s < 10) return \'刚刚\';\n  if (s < 60) return s + \' 秒前\';\n  if (s < 3600) return Math.floor(s / 60) + \' 分钟前\';\n  if (s < 86400) return Math.floor(s / 3600) + \' 小时前\';\n  return Math.floor(s / 86400) + \' 天前\';\n}\n\nfunction tzName() {\n  const o = Number(state.settings.timezone_offset || 0);\n  const mins = Math.abs(o) % 60;\n  return \'UTC\' + (o >= 0 ? \'+\' : \'−\') + Math.floor(Math.abs(o) / 60) + (mins ? \':\' + String(mins).padStart(2, \'0\') : \'\');\n}\n\nfunction toast(message, error = false) {\n  clearTimeout(state.toast);\n  const host = $(\'modal\').open ? $(\'modal\') : document.body;\n  const el = $(\'toast\');\n  host.appendChild(el);\n  el.setAttribute(\'role\', error ? \'alert\' : \'status\');\n  el.textContent = message;\n  el.className = error ? \'error\' : \'\';\n  el.hidden = false;\n  state.toast = setTimeout(() => { el.hidden = true; }, 5000);\n}\n\nfunction cancelled() {\n  const error = new Error(\'请求已取消\');\n  error.name = \'AbortError\';\n  return error;\n}\n\nfunction clearSyncFollowup() {\n  if (state.syncFollowup) {\n    clearTimeout(state.syncFollowup.timer);\n    state.syncFollowup.controller?.abort();\n    state.syncFollowup = null;\n  }\n}\n\nfunction cancelRequests() {\n  state.epoch++;\n  clearSyncFollowup();\n  for (const controller of state.requests) controller.abort();\n  state.requests.clear();\n  state.refreshTask = null;\n}\n\nasync function api(path, method = \'GET\', body, { signal } = {}) {\n  const epoch = state.epoch;\n  const controller = new AbortController();\n  const headers = {};\n  let timedOut = false;\n\n  const abort = () => controller.abort();\n  if (signal?.aborted) throw cancelled();\n  signal?.addEventListener(\'abort\', abort, { once: true });\n  state.requests.add(controller);\n  const timer = setTimeout(() => {\n    timedOut = true;\n    controller.abort();\n  }, REQUEST_TIMEOUT_MS);\n\n  try {\n    if (method !== \'GET\') {\n      headers[\'Content-Type\'] = \'application/json\';\n      if (state.session) headers[\'X-CSRF-Token\'] = state.session.csrf;\n    }\n    const response = await fetch(path, {\n      method,\n      headers,\n      body: method === \'GET\' ? undefined : JSON.stringify(body || {}),\n      credentials: \'same-origin\',\n      cache: \'no-store\',\n      signal: controller.signal,\n    });\n    let data;\n    try {\n      data = await response.json();\n    } catch (error) {\n      if (controller.signal.aborted) throw error;\n      const type = response.headers.get(\'content-type\') || \'未知类型\';\n      throw new Error(`接口 ${path} 返回 HTTP ${response.status}（${type}），不是 JSON，请检查中控日志或反向代理。`);\n    }\n    if (epoch !== state.epoch || controller.signal.aborted) throw cancelled();\n    if (!response.ok) {\n      if (response.status === 401 && path !== \'/api/auth/login\') showLogin();\n      throw new Error(data.error || \'请求未完成\');\n    }\n    return data;\n  } catch (error) {\n    if (epoch !== state.epoch) throw cancelled();\n    if (timedOut) throw new Error(\'请求超时，请检查网络后重试。\');\n    if (controller.signal.aborted) throw cancelled();\n    throw error;\n  } finally {\n    clearTimeout(timer);\n    signal?.removeEventListener(\'abort\', abort);\n    state.requests.delete(controller);\n  }\n}\n\nfunction showLogin() {\n  cancelRequests();\n  Object.assign(state, {\n    activity: null,\n    activityFilter: { user_id: \'\', node_id: \'\', days: 7, q: \'\' },\n    session: null,\n    users: [],\n    nodes: [],\n    subscriptions: [],\n    overview: null,\n    chart: null,\n    logs: [],\n    settings: { timezone_offset: 480, activity_retention_days: 30 },\n    settingsLoaded: false,\n    settingsDirty: false,\n    activityRetentionDirty: false,\n    templatesDirty: false,\n    updateInfo: null,\n    userMonth: \'\',\n    userPeriod: null,\n  });\n  $(\'app\').hidden = true;\n  $(\'loading\').hidden = true;\n  $(\'login\').hidden = false;\n  closeModal();\n}\n\nfunction showApp() {\n  cancelRequests();\n  $(\'login\').hidden = true;\n  $(\'loading\').hidden = true;\n  $(\'app\').hidden = false;\n  $(\'account\').textContent = state.session.username;\n  $(\'version\').textContent = state.session.version;\n  $(\'sidebar-origin\').textContent = location.host;\n  const selected = location.hash.slice(1);\n  state.view = views[selected] ? selected : \'overview\';\n  setView(state.view, false);\n}\n\nfunction empty(title, description = \'\', action = \'\') {\n  return `<div class="empty"><span class="empty-icon">◫</span><h3>${esc(title)}</h3>${description ? `<p>${esc(description)}</p>` : \'\'}${action}</div>`;\n}\n\nfunction badge(label, color = \'\') {\n  return `<span class="badge ${color}">${esc(label)}</span>`;\n}\n\nfunction nodeBadge(node) {\n  if (node.status === \'deleted\') return badge(\'已归档\', \'gray\');\n  if (node.status === \'detached\') return badge(\'已解绑\', \'gray\');\n  if (node.status === \'unjoined\') return badge(\'等待接入\', \'gray\');\n  if (node.last_error) return badge(\'应用失败\', \'red\');\n  if (!node.online) return badge(\'中控离线\', \'gray\');\n  if (node.revision !== node.applied_revision) return badge(\'待同步\', \'amber\');\n  return badge(\'已同步\');\n}\n\nfunction userNodes(user) {\n  if (!user.nodes.length) return \'<span class="muted small">未分配</span>\';\n  return `<div class="node-tags">${user.nodes.map(n => `<span class="tag" title="${esc(n.name)}">${esc(n.name)}</span>`).join(\'\')}</div>`;\n}\n\nfunction userStatus(user) {\n  const pending = user.nodes.some(n => n.status === \'active\' && (n.revision !== n.applied_revision || n.last_seen < Date.now() / 1000 - 150));\n  const base = user.enabled ? (user.quota_blocked ? badge(\'额度用尽\', \'amber\') : badge(\'已启用\')) : badge(\'已禁用\', \'gray\');\n  return base + (pending ? \' \' + badge(\'待节点确认\', \'amber\') : \'\');\n}\n\nfunction userRows(users, compact = false) {\n  return users.map(user => `<tr>\n    <td><div class="user-cell"><span class="avatar">${esc(user.name.slice(0, 1).toUpperCase())}</span><div><div class="cell-title">${esc(user.name)}</div><div class="cell-sub">${user.quota_bytes ? `${bytes(user.quota_used)} / ${bytes(user.quota_bytes)} · ${user.quota_period === \'monthly\' ? \'本月\' : \'累计\'}` : esc(user.id.slice(0, 14)) + \'…\'}</div></div></div></td>\n    <td>${userNodes(user)}</td>\n    <td>${userStatus(user)}</td>\n    <td class="traffic-number traffic-up" data-label="↑ 上传">${bytes(compact ? user.up : user.period_up)}</td>\n    <td class="traffic-number traffic-down" data-label="↓ 下载">${bytes(compact ? user.down : user.period_down)}</td>\n    <td class="traffic-number" data-label="合计"><strong>${bytes(compact ? user.total : user.period_total)}</strong></td>\n    <td><div class="table-actions">\n      <button data-action="activity-user" data-id="${user.id}">分析</button>\n      <button data-action="traffic" data-id="${user.id}">流量</button>\n      <button data-action="subscription" data-id="${user.id}">订阅</button>\n      ${compact ? \'\' : `\n      <button data-action="quota-user" data-id="${user.id}">额度</button>\n      <button data-action="edit-user" data-id="${user.id}">编辑</button>\n      <button data-action="toggle-user" data-id="${user.id}">${user.enabled ? \'禁用\' : \'启用\'}</button>\n      <button data-action="delete-user" data-id="${user.id}" class="red">删除</button>`}\n    </div></td>\n  </tr>`).join(\'\');\n}\n\nfunction trafficDirections(value) {\n  return `<div class="metric-directions"><span class="traffic-up">↑ 上传<strong>${bytes(value.up)}</strong></span><span class="traffic-down">↓ 下载<strong>${bytes(value.down)}</strong></span></div>`;\n}\n\nfunction renderOverview() {\n  const o = state.overview;\n  if (!o) {\n    $(\'content\').innerHTML = empty(\'正在读取数据…\');\n    return;\n  }\n  const activeUsers = state.users.filter(u => !u.deleted).sort((a, b) => b.total - a.total).slice(0, 5);\n  $(\'content\').innerHTML = `\n    <div class="cards">\n      <div class="card metric-primary"><div class="metric-title">累计用户流量<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 16 11 10l4 4 5-8M15 6h5v5M4 4v16h16"/></svg></span></div><div class="metric-value">${bytes(o.lifetime.total)}</div>${trafficDirections(o.lifetime)}</div>\n      <div class="card"><div class="metric-title">今日流量<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.5 2"/></svg></span></div><div class="metric-value">${bytes(o.today.total)}</div>${trafficDirections(o.today)}</div>\n      <div class="card"><div class="metric-title">在线服务器<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="3.5" width="17" height="7" rx="2"/><rect x="3.5" y="13.5" width="17" height="7" rx="2"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/></svg></span></div><div class="metric-value">${o.online_nodes}<small>/ ${o.nodes} 台</small></div>${o.pending_nodes ? `<div class="metric-note">${o.pending_nodes} 台待接入</div>` : \'\'}</div>\n      <div class="card"><div class="metric-title">代理用户<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="3.25"/><path d="M3 20v-2a6 6 0 0 1 12 0v2M16 5a3.25 3.25 0 0 1 0 6.5M17.5 14a5 5 0 0 1 3.5 4.75V20"/></svg></span></div><div class="metric-value">${o.users}<small>位</small></div><div class="metric-note"><strong>${o.enabled_users} 位启用</strong> · ${o.users - o.enabled_users} 位禁用</div></div>\n    </div>\n    <div class="section-grid">\n      <section class="card"><div class="card-head"><div><h3>近 7 天流量</h3></div></div><div id="overview-chart"></div></section>\n      <section class="card"><div class="card-head"><div><h3>运行状态</h3></div></div>\n        <div class="mini-stat"><span class="status-row"><i class="status-dot"></i>在线服务器</span><strong>${o.online_nodes}<small class="muted small"> / ${o.nodes}</small></strong></div>\n        <div class="mini-stat"><span class="status-row"><i class="status-dot amber"></i>配置待生效</span><strong>${o.unsynced_nodes}</strong></div>\n        <div class="mini-stat"><span class="status-row"><i class="status-dot red"></i>应用或采集异常</span><strong>${o.error_nodes}</strong></div>\n        <div class="mini-stat monthly-stat"><div class="monthly-summary"><span class="muted">本月累计</span><strong>${bytes(o.month.total)}</strong></div>${trafficDirections(o.month)}</div>\n      </section>\n    </div>\n    <div class="section-header"><h3>用户流量排行</h3><button class="text-button" data-view="users">查看全部 →</button></div>\n    <section class="card table-card">${activeUsers.length ? `<div class="table-scroll"><table class="users-table"><thead><tr><th>用户</th><th>授权服务器</th><th>状态</th><th>累计上传</th><th>累计下载</th><th>合计</th><th>操作</th></tr></thead><tbody>${userRows(activeUsers, true)}</tbody></table></div>` : empty(\'还没有用户\', \'\', \'<button class="primary" data-action="new-node">接入服务器</button>\')}</section>`;\n  drawChart(\'overview-chart\', state.chart?.daily || [], true);\n}\n\nfunction drawChart(target, rows, split = false) {\n  const el = $(target);\n  if (!el) return;\n  el.chartRows = rows;\n  el.chartSplit = split;\n  const width = Math.max(240, el.clientWidth || 640);\n  const height = width < 400 ? 170 : 180;\n  const left = width < 400 ? 52 : 60;\n  const right = 12;\n  const top = 18;\n  const bottom = 20;\n  const series = split\n    ? [{ key: \'up\', label: \'上传\', color: \'var(--upload)\' }, { key: \'down\', label: \'下载\', color: \'var(--download)\' }]\n    : [{ key: \'total\', label: \'合计\', color: \'var(--accent)\' }];\n  const peak = Math.max(0, ...series.flatMap(item => rows.map(row => Number(row[item.key]) || 0)));\n  const max = Math.max(1, peak);\n  const total = rows.reduce((sum, row) => sum + (Number(row.total) || 0), 0);\n  const baseline = height - bottom;\n  const plotHeight = baseline - top;\n  const grid = [0, 0.25, 0.5, 0.75, 1].map(fraction => {\n    const y = baseline - fraction * plotHeight;\n    return `<line x1="${left}" x2="${width - right}" y1="${y}" y2="${y}" stroke="var(--line)" stroke-dasharray="3 5"/><text x="${left - 10}" y="${y + 3}" text-anchor="end" fill="var(--muted)" font-size="10">${bytes(fraction * peak)}</text>`;\n  }).join(\'\');\n  const plots = series.map(item => {\n    const points = rows.map((row, index) => [\n      left + index * (width - left - right) / Math.max(1, rows.length - 1),\n      baseline - (Number(row[item.key]) || 0) / max * plotHeight,\n    ]);\n    const line = points.map((p, i) => `${i ? \'L\' : \'M\'}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join(\' \');\n    const area = points.length ? `${line} L${points.at(-1)[0]},${baseline} L${points[0][0]},${baseline} Z` : \'\';\n    const markers = points.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="${i === points.length - 1 ? 3.5 : 2}" fill="var(--panel)" stroke="${item.color}" stroke-width="1.7"><title>${esc(rows[i].date)} · ${item.label} ${bytes(rows[i][item.key])}</title></circle>`).join(\'\');\n    return `<defs><linearGradient id="${target}-${item.key}-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${item.color}" stop-opacity="0.1"/><stop offset="100%" stop-color="${item.color}" stop-opacity="0.01"/></linearGradient></defs><path d="${area}" fill="url(#${target}-${item.key}-fill)"/><path d="${line}" fill="none" stroke="${item.color}" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>${markers}`;\n  }).join(\'\');\n  const summaryRight = split\n    ? `<div class="traffic-legend"><span><i></i>上传 ${bytes(rows.reduce((s, r) => s + (Number(r.up) || 0), 0))}</span><span class="download"><i></i>下载 ${bytes(rows.reduce((s, r) => s + (Number(r.down) || 0), 0))}</span></div>`\n    : `<span>本期合计 · 日均 ${bytes(total / Math.max(1, rows.length))}</span>`;\n  el.innerHTML = `\n    <div class="chart-summary"><strong>${bytes(total)}</strong>${summaryRight}</div>\n    <svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(rows.length + \' 天\' + (split ? \'上传与下载\' : \'流量\') + \'趋势，合计 \' + bytes(total))}">${grid}${plots}</svg>\n    <div class="chart-labels"><span>${esc(rows[0]?.date || \'—\')}</span><span>${peak ? (split ? \'单向峰值 \' : \'峰值 \') + bytes(peak) : \'暂无上报流量\'}</span><span>${esc(rows.at(-1)?.date || \'—\')}</span></div>`;\n}\n\nfunction monthLabel(value) {\n  if (!/^\\d{4}-\\d{2}$/.test(value || \'\')) return \'本月\';\n  const [year, month] = value.split(\'-\');\n  return `${year} 年 ${Number(month)} 月`;\n}\n\nfunction monthOptions(period) {\n  return (period?.months || []).map(month => `<option value="${esc(month)}" ${month === period.month ? \'selected\' : \'\'}>${monthLabel(month)}${month === period.latest_month ? \' · 本月\' : \'\'}</option>`).join(\'\');\n}\n\nfunction periodNote(period) {\n  return period?.partial ? \'<p class="period-caption">此月部分明细已超过 180 天保留期，合计可能不完整。</p>\' : \'\';\n}\n\nfunction renderUsers() {\n  const query = $(\'search\').value.toLowerCase();\n  const users = state.users.filter(user => !user.deleted && (!query || user.name.toLowerCase().includes(query) || user.nodes.some(node => node.name.toLowerCase().includes(query))));\n  const period = state.userPeriod;\n  $(\'user-month\').innerHTML = monthOptions(period);\n  $(\'user-month\').disabled = !period;\n  $(\'content\').innerHTML = `<section class="card table-card">\n    <div class="table-heading"><div><h3>${monthLabel(period?.month)} · 用户流量</h3></div><span>${users.length} 位用户</span></div>\n    ${users.length ? `<div class="table-scroll"><table class="users-table"><thead><tr><th>用户</th><th>授权服务器</th><th>状态</th><th>↑ 上传</th><th>↓ 下载</th><th>合计</th><th>操作</th></tr></thead><tbody>${userRows(users)}</tbody></table></div>` : empty(query ? \'没有匹配的用户\' : \'还没有用户\', \'\', \'<button class="primary" data-action="new-user">新增用户</button>\')}\n  </section>${periodNote(period)}`;\n}\n\nfunction serverActions(n) {\n  const button = (action, label, danger = false) => `<button class="${danger ? \'danger\' : \'\'}" data-action="${action}" data-id="${esc(n.id)}">${label}</button>`;\n  const buttons = [button(\'node-detail\', \'详情\')];\n  if (n.status === \'deleted\') return buttons.join(\'\') + button(\'restore-node\', \'恢复为未绑定\');\n  buttons.unshift(button(\'join-code\', n.status === \'active\' ? \'重连接入码\' : n.status === \'detached\' ? \'重绑此服务器\' : \'生成接入码\'));\n  buttons.push(button(\'rename-node\', \'改名\'));\n  if (n.registered) buttons.push(button(\'revoke-node\', \'解绑\', true));\n  return buttons.join(\'\') + button(\'delete-node\', \'归档\', true);\n}\n\nfunction renderNodes() {\n  const q = $(\'search\').value.toLowerCase();\n  const nodes = state.nodes.filter(n => !q || n.name.toLowerCase().includes(q) || n.hostname.toLowerCase().includes(q));\n  const card = n => `<section class="card node-card">\n    <div class="card-head"><div><div class="node-name">${esc(n.name)}</div><div class="node-id">${esc(n.hostname || n.id.slice(0, 18) + \'…\')}</div></div>${nodeBadge(n)}</div>\n    <div class="node-metrics"><div><span>累计用户流量</span><strong>${bytes(n.total)}</strong></div><div><span>已分配用户</span><strong>${n.users_count} 位</strong></div></div>\n    <div class="node-line"><span>最后同步</span><b title="${stamp(n.last_seen)}">${n.online ? relative(n.last_seen) : stamp(n.last_seen)}</b></div>\n    <div class="node-line"><span>已生效 / 目标</span><b>${n.applied_revision} / ${n.revision}</b></div>\n    <div class="node-line"><span>代理服务</span><b>${!n.last_seen ? \'尚未确认\' : (n.online ? \'\' : \'上次上报 · \') + (n.service_running ? \'运行中\' : \'已停止\')}</b></div>\n    ${!n.online && n.registered ? \'<p class="form-help">离线期间的授权和额度变更等待节点上线。</p>\' : \'\'}\n    ${n.last_error ? `<div class="node-error">${esc(n.last_error)}</div>` : \'\'}\n    <div class="node-buttons">${serverActions(n)}</div>\n  </section>`;\n  const live = nodes.filter(n => n.status !== \'deleted\');\n  const archived = nodes.filter(n => n.status === \'deleted\');\n  $(\'content\').innerHTML = `<div class="node-grid">${live.map(card).join(\'\') || empty(\'暂无匹配的服务器\', \'\', \'<button class="primary" data-action="new-node">添加服务器</button>\')}</div>`\n    + (archived.length ? `<details><summary>归档服务器与历史流量（${archived.length}）</summary><div class="node-grid">${archived.map(card).join(\'\')}</div></details>` : \'\');\n}\n\nfunction subscriptionStatus(data) {\n  if (data.subscription_enabled === false) return badge(\'已失效\', \'gray\');\n  if (data.subscription_expired) return badge(\'已过期\', \'amber\');\n  if (!data.enabled) return badge(\'用户已禁用\', \'gray\');\n  if (data.quota_blocked) return badge(\'额度用尽\', \'amber\');\n  return badge(\'有效\');\n}\n\nfunction filteredSubscriptions() {\n  const query = $(\'search\').value.toLowerCase();\n  return state.subscriptions.filter(item => !query || (item.name + \' \' + (item.subscription_name || \'plzquick\')).toLowerCase().includes(query));\n}\n\nfunction subscriptionRows(rows = filteredSubscriptions()) {\n  if (!rows.length) return empty($(\'search\').value ? \'没有匹配的订阅\' : \'还没有用户订阅\');\n  return `<div class="table-scroll"><table class="subscriptions-table"><thead><tr><th>用户</th><th>订阅名称</th><th>节点</th><th>过期时间（${tzName()}）</th><th>状态</th><th>操作</th></tr></thead><tbody>${rows.map(item => `<tr><td class="cell-title">${esc(item.name)}</td><td data-label="订阅">${esc(item.subscription_name || \'plzquick\')}</td><td data-label="节点">${item.nodes_count}</td><td data-label="过期时间">${item.subscription_expires_at ? stamp(item.subscription_expires_at) : \'永不过期\'}</td><td>${subscriptionStatus(item)}</td><td><div class="table-actions"><button data-action="subscription" data-id="${esc(item.id)}">链接与设置</button></div></td></tr>`).join(\'\')}</tbody></table></div>`;\n}\n\nfunction renderSubscriptions(listOnly = false) {\n  const rows = filteredSubscriptions();\n  if (listOnly) {\n    $(\'subscription-list\').innerHTML = subscriptionRows(rows);\n    $(\'subscription-count\').textContent = rows.length + \' 个\';\n    return;\n  }\n  $(\'content\').innerHTML = `\n    <section class="card table-card"><div class="table-heading"><h3>用户订阅</h3><span id="subscription-count">${rows.length} 个</span></div><div id="subscription-list">${subscriptionRows(rows)}</div></section>\n    <details class="card subscription-templates"><summary>订阅模板</summary>\n      <form id="subscription-template-form" class="form-grid">\n        <label>节点名称模板<input name="node_name_template" value="${esc(state.settings.node_name_template || \'{{server}} · {{inbound}}\')}" maxlength="160" required></label>\n        <p class="form-help">{{server}} 服务器 · {{inbound}} 入口 · {{username}} 用户 · {{index}} 序号</p>\n        <label>Clash / Mihomo 模板<textarea name="clash_template" rows="9" required spellcheck="false">${esc(state.settings.clash_template || \'\')}</textarea></label>\n        <p class="form-help">{{proxies}} 节点列表 · {{proxy_names}} 节点名称 · {{subscription_name}} 订阅名称 · {{group_name}} 策略组名 · {{proxy_groups}} 策略组 · {{rules}} 规则</p>\n        <div class="form-footer"><button type="submit" class="primary">保存模板</button></div>\n      </form>\n    </details>`;\n}\n\nfunction activityPath() {\n  return \'activity?\' + Object.entries(state.activityFilter).map(([key, value]) => encodeURIComponent(key) + \'=\' + encodeURIComponent(value)).join(\'&\');\n}\n\nfunction activityBars(data) {\n  const rows = data.daily || [];\n  const max = Math.max(1, ...rows.map(r => Number(r.count) || 0));\n  const bars = rows.map(row => {\n    const count = Number(row.count) || 0;\n    const h = Math.max(count ? 2 : 0, count / max * 100);\n    return `<div class="activity-bar" title="${esc(row.date)} · ${count} 次"><svg viewBox="0 0 10 100" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="${100 - h}" width="10" height="${h}" rx="1" fill="#568ded"/></svg></div>`;\n  }).join(\'\');\n  return `<div class="activity-bars" aria-label="每日域名访问次数">${bars}</div><div class="activity-chart-axis"><span>${esc(rows[0]?.date || \'—\')}</span><span>${esc(rows.at(-1)?.date || \'—\')}</span></div>`;\n}\n\nfunction renderActivity(bodyOnly = false) {\n  const data = state.activity;\n  const filter = state.activityFilter;\n  const options = (rows, selected) => rows.map(row => `<option value="${esc(row.id)}" ${row.id === selected ? \'selected\' : \'\'}>${esc(row.name)}</option>`).join(\'\');\n  if (!bodyOnly) {\n    const dayOpts = [[1, \'近 1 天\'], [7, \'近 7 天\'], [30, \'近 30 天\']]\n      .map(([value, label]) => `<option value="${value}" ${Number(filter.days) === value ? \'selected\' : \'\'}>${label}</option>`).join(\'\');\n    $(\'content\').innerHTML = `\n      <form id="activity-filter-form" class="activity-filters">\n        <label>用户<select name="user_id"><option value="">全部用户</option>${options(data?.users || state.users, filter.user_id)}</select></label>\n        <label>服务器<select name="node_id"><option value="">全部服务器</option>${options(data?.nodes || state.nodes, filter.node_id)}</select></label>\n        <label>时间<select name="days">${dayOpts}</select></label>\n        <label class="activity-search">域名<input name="q" value="${esc(filter.q)}" maxlength="100" placeholder="按域名子串过滤"></label>\n        <button type="submit" class="primary">查询</button>\n      </form>\n      <div id="activity-body"></div>`;\n  }\n  if (!data) {\n    $(\'activity-body\').innerHTML = empty(\'正在读取行为记录…\');\n    return;\n  }\n  for (const [name, rows] of [[\'user_id\', data.users], [\'node_id\', data.nodes]]) {\n    const select = $(\'activity-filter-form\')?.elements.namedItem(name);\n    if (select && select.options?.length === 1) select.insertAdjacentHTML(\'beforeend\', options(rows, filter[name]));\n  }\n  const s = data.summary || {};\n  const ranking = (title, rows) => `<section class="card activity-ranking"><div class="card-head"><h3>${title}</h3></div>${(rows || []).length ? rows.map((row, index) => `<div class="activity-rank-row"><span class="activity-rank-index">${index + 1}</span><span class="mono" title="${esc(row.name)}">${esc(row.name)}</span><strong>${Number(row.count).toLocaleString()}</strong></div>`).join(\'\') : \'<div class="activity-no-data muted">暂无记录</div>\'}</section>`;\n  $(\'activity-body\').innerHTML = `\n    <div class="cards activity-metrics">\n      <div class="card metric-primary"><div class="metric-title">域名访问次数</div><div class="metric-value">${Number(s.domain_hits || 0).toLocaleString()}</div></div>\n      <div class="card"><div class="metric-title">访问域名数</div><div class="metric-value">${Number(s.unique_domains || 0).toLocaleString()}</div></div>\n      <div class="card"><div class="metric-title">来源 IP 数</div><div class="metric-value">${Number(s.unique_ips || 0).toLocaleString()}</div></div>\n      <div class="card"><div class="metric-title">最近日期</div><div class="activity-last">${s.last_date ? esc(s.last_date) : \'暂无\'}</div></div>\n    </div>\n    <section class="card activity-chart"><div class="card-head"><h3>每日域名访问趋势</h3><span class="muted small">近 ${data.days} 天（保留 ${data.retention_days} 天）</span></div>${activityBars(data)}</section>\n    <div class="activity-rankings">${ranking(\'域名 Top 排行\', data.domains)}${ranking(\'来源 IP Top 排行\', data.sources)}</div>`;\n}\n\nfunction renderLogs() {\n  $(\'content\').innerHTML = `<section class="card table-card">${state.logs.length ? `<div class="table-scroll"><table><thead><tr><th>时间（${tzName()}）</th><th>操作者</th><th>操作</th><th>详情</th></tr></thead><tbody>${state.logs.map(l => `<tr><td>${stamp(l.ts)}</td><td class="mono">${esc(l.actor.length > 18 ? l.actor.slice(0, 16) + \'…\' : l.actor)}</td><td class="log-action">${esc(l.action)}</td><td class="log-detail">${esc(l.detail)}</td></tr>`).join(\'\')}</tbody></table></div>` : empty(\'暂无操作记录\')}</section>`;\n}\n\nfunction renderUpdateStatus() {\n  const info = state.updateInfo;\n  if (!info) return `<p class="form-help">当前版本：<strong>v${esc(state.session?.version || \'\')}</strong>。点击下方按钮从 GitHub 检查最新版本。</p>`;\n  if (!info.can_write) return `<p class="form-error">当前版本 v${esc(info.current_version)}，远端版本 v${esc(info.remote_version)}。当前进程无写权限，无法在线更新。</p>`;\n  if (info.same_content) return `<p class="form-help">当前版本：<strong>v${esc(info.current_version)}</strong>（已与远端 v${esc(info.remote_version)} 完全一致）。</p>`;\n  return `<p class="form-help">当前版本：<strong>v${esc(info.current_version)}</strong> → 发现新版：<strong>v${esc(info.remote_version)}</strong>（摘要 <span class="mono">${esc(info.remote_sha256.slice(0, 12))}</span>）。更新前会自动备份旧版并进行数据库自检。</p>`;\n}\n\nfunction renderSettings() {\n  const info = state.updateInfo;\n  const canApply = Boolean(info && info.can_write);\n  $(\'content\').innerHTML = `<div class="settings-grid">\n    <section class="card"><div class="card-head"><div><h3>修改管理员密码</h3><p>修改后，所有已登录会话都会退出。</p></div></div>\n      <form id="password-form">\n        <label>当前密码<input name="old_password" type="password" required autocomplete="current-password" maxlength="256"></label>\n        <label>新密码<input name="new_password" type="password" required minlength="12" maxlength="256" autocomplete="new-password" placeholder="至少 12 个字符"></label>\n        <label>再次输入新密码<input name="confirm_password" type="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>\n        <div class="form-footer"><button class="primary" type="submit">更新密码</button></div>\n      </form>\n    </section>\n    <div class="form-grid">\n      <section class="card"><div class="card-head"><div><h3>中控面板更新</h3></div></div><div id="update-status">${renderUpdateStatus()}</div>\n        <div class="form-footer"><button type="button" data-action="check-update">检查更新</button><button type="button" class="primary" data-action="apply-update" ${canApply ? \'\' : \'disabled\'}>${info && info.same_content ? \'强制重新安装\' : \'立即更新并重启\'}</button></div>\n      </section>\n      <section class="card"><div class="card-head"><div><h3>数据备份</h3></div></div><p class="muted">备份包含代理认证资料，请妥善保管。</p><div class="form-footer"><a class="inline-link" href="/api/admin/backup">下载数据库备份 ↓</a></div></section>\n      <section class="card"><div class="card-head"><div><h3>统计时区</h3></div></div>\n        <form id="timezone-form">\n          <label>时区偏移（分钟）<input name="timezone_offset" type="number" min="-720" max="840" step="15" value="${Number(state.settings.timezone_offset)}" required></label>\n          <p class="form-help">UTC+8 = 480；UTC = 0。流量明细按天保留 180 天。</p>\n          <div class="form-footer"><button type="submit">保存时区</button></div>\n        </form>\n      </section>\n      <section class="card"><div class="card-head"><h3>行为记录保留</h3></div>\n        <form id="activity-retention-form">\n          <label>保留天数（1–90 天）<input name="activity_retention_days" type="number" min="1" max="90" value="${Number(state.settings.activity_retention_days || 30)}" required></label>\n          <div class="form-footer"><button type="submit">保存期限</button></div>\n        </form>\n      </section>\n    </div>\n  </div>`;\n}\n\nfunction render() {\n  let status = state.view === \'overview\' ? state.overview : null;\n  if (state.view === \'nodes\' || state.view === \'users\') {\n    const active = state.nodes.filter(node => node.status === \'active\');\n    status = {\n      pending_nodes: state.nodes.filter(node => node.status === \'unjoined\').length,\n      unsynced_nodes: active.filter(node => node.revision !== node.applied_revision).length,\n      error_nodes: active.filter(node => node.last_error).length,\n    };\n  }\n  const messages = [];\n  if (status?.pending_nodes) messages.push(`${status.pending_nodes} 台服务器等待接入。`);\n  if (status?.unsynced_nodes) messages.push(`${status.unsynced_nodes} 台服务器的配置等待同步。`);\n  if (status?.error_nodes) messages.push(`${status.error_nodes} 台服务器需要处理，请查看服务器详情。`);\n  $(\'notice\').hidden = !messages.length;\n  $(\'notice\').className = \'notice\';\n  $(\'notice\').textContent = messages.join(\' \');\n  const renderers = {\n    overview: renderOverview,\n    users: renderUsers,\n    nodes: renderNodes,\n    subscriptions: renderSubscriptions,\n    activity: renderActivity,\n    logs: renderLogs,\n    settings: renderSettings,\n  };\n  renderers[state.view]();\n}\n\nfunction setView(view, fetchNow = true) {\n  if (!views[view]) return;\n  if (fetchNow && view === state.view) return refresh(true);\n  clearSyncFollowup();\n  state.refreshTask?.controller.abort();\n  state.refreshTask = null;\n  state.view = view;\n  state.settingsDirty = false;\n  state.activityRetentionDirty = false;\n  state.templatesDirty = false;\n  location.hash = view;\n  const [title, crumb] = views[view];\n  $(\'page-title\').textContent = title;\n  $(\'crumb\').textContent = crumb;\n  document.querySelectorAll(\'#nav button\').forEach(b => b.classList.toggle(\'active\', b.dataset.view === view));\n  $(\'filter-bar\').hidden = ![\'users\', \'nodes\', \'subscriptions\'].includes(view);\n  $(\'month-filter\').hidden = view !== \'users\';\n  $(\'search\').value = \'\';\n  const searchLabel = view === \'subscriptions\' ? \'搜索用户名或订阅名称\' : view === \'nodes\' ? \'搜索服务器名称或主机名\' : \'搜索用户名或服务器\';\n  $(\'search\').placeholder = searchLabel;\n  $(\'search\').ariaLabel = searchLabel;\n  $(\'page-actions\').innerHTML = view === \'users\'\n    ? \'<button class="primary" data-action="new-user">＋ 新增用户</button>\'\n    : view === \'nodes\'\n      ? \'<button class="primary" data-action="new-node">＋ 添加服务器</button>\'\n      : view === \'overview\'\n        ? \'<button data-action="refresh">刷新</button><button class="primary" data-action="new-node">＋ 接入服务器</button>\'\n        : \'\';\n  render();\n  if (fetchNow) return refresh(true);\n}\n\nasync function refresh(force = false) {\n  if (!state.session || (!force && (document.hidden || $(\'modal\').open || state.view === \'settings\'))) return false;\n  if (state.refreshTask) {\n    if (!force) return false;\n    state.refreshTask.controller.abort();\n  }\n  const task = { view: state.view, epoch: state.epoch, controller: new AbortController() };\n  state.refreshTask = task;\n  const viewPaths = {\n    overview: [\'overview\', \'users\', \'traffic?days=7\'],\n    users: [state.userMonth ? \'users?month=\' + encodeURIComponent(state.userMonth) : \'users\', \'nodes\'],\n    nodes: [\'nodes\'],\n    subscriptions: [\'subscriptions\'],\n    activity: [activityPath()],\n    logs: [\'logs\'],\n    settings: [\'settings\'],\n  };\n  const paths = viewPaths[task.view].slice();\n  if (!state.settingsLoaded && !paths.includes(\'settings\')) paths.push(\'settings\');\n  try {\n    const results = await Promise.all(paths.map(path => api(\'/api/admin/\' + path, \'GET\', undefined, { signal: task.controller.signal })));\n    if (task !== state.refreshTask || task.epoch !== state.epoch || task.view !== state.view || !state.session) return false;\n    paths.forEach((path, index) => {\n      const data = results[index];\n      const base = path.split(\'?\')[0];\n      if (path === \'overview\') state.overview = data;\n      else if (base === \'users\') {\n        state.users = data.users;\n        state.userPeriod = data.period || null;\n      } else if (path === \'nodes\') state.nodes = data.nodes;\n      else if (path === \'subscriptions\') state.subscriptions = data.subscriptions;\n      else if (base === \'activity\') state.activity = data;\n      else if (path === \'logs\') state.logs = data.logs;\n      else if (path === \'settings\') {\n        state.settings = data;\n        state.settingsLoaded = true;\n      } else state.chart = data;\n      if (Number.isFinite(data.timezone_offset)) {\n        state.settings = { ...state.settings, timezone_offset: data.timezone_offset };\n      }\n    });\n    if (task.view === \'settings\') {\n      const tzInput = $(\'timezone-form\')?.elements.namedItem(\'timezone_offset\');\n      if (tzInput && !state.settingsDirty) tzInput.value = state.settings.timezone_offset;\n      const retInput = $(\'activity-retention-form\')?.elements.namedItem(\'activity_retention_days\');\n      if (retInput && !state.activityRetentionDirty) retInput.value = state.settings.activity_retention_days;\n      $(\'notice\').hidden = true;\n    } else if (task.view === \'subscriptions\') {\n      renderSubscriptions(true);\n      if (!state.templatesDirty) {\n        const form = $(\'subscription-template-form\');\n        for (const key of [\'node_name_template\', \'clash_template\']) {\n          const input = form?.elements.namedItem(key);\n          if (input) input.value = state.settings[key] || \'\';\n        }\n      }\n    } else if (task.view === \'activity\') {\n      renderActivity(true);\n    } else {\n      render();\n    }\n    $(\'last-refresh\').textContent = \'更新于 \' + stamp(Math.floor(Date.now() / 1000)).slice(11) + \' · \' + tzName();\n    $(\'clock\').textContent = stamp(Math.floor(Date.now() / 1000)).slice(0, 10);\n    return true;\n  } catch (error) {\n    task.controller.abort();\n    if (error.name !== \'AbortError\' && task === state.refreshTask && task.epoch === state.epoch && state.session) {\n      $(\'notice\').hidden = false;\n      $(\'notice\').className = \'notice error\';\n      $(\'notice\').textContent = error.message;\n    }\n    return false;\n  } finally {\n    if (state.refreshTask === task) {\n      state.refreshTask = null;\n      $(\'content\').classList.toggle(\'is-loading\', false);\n    }\n  }\n}\n\nfunction modal(title, body, large = false) {\n  $(\'modal-title\').textContent = title;\n  $(\'modal-body\').innerHTML = body;\n  $(\'modal\').className = large ? \'large\' : \'\';\n  if (!$(\'modal\').open) $(\'modal\').showModal();\n}\n\nfunction followSync() {\n  clearSyncFollowup();\n  toast(\'已保存，节点将在约 60 秒内自动同步\');\n}\n\nfunction clearTraffic() {\n  state.trafficTask?.controller.abort();\n  state.trafficTask = null;\n  state.trafficUser = null;\n}\n\nfunction clearSubscription() {\n  state.subscriptionTask?.controller.abort();\n  state.subscriptionTask = null;\n}\n\nfunction closeModal() {\n  clearTraffic();\n  clearSubscription();\n  if ($(\'modal\').open) $(\'modal\').close();\n  $(\'modal-body\').innerHTML = \'\';\n}\n\nfunction localDateTime(value) {\n  if (!value) return \'\';\n  const date = new Date(Number(value) * 1000);\n  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);\n}\n\nfunction renderSubscription(data) {\n  const origin = (state.session.origin || location.origin).replace(/\\/$/, \'\');\n  const allowed = data.enabled && !data.quota_blocked && data.nodes_count > 0 && data.subscription_enabled !== false && !data.subscription_expired;\n  const url = origin + data.url;\n  const downloadRow = allowed ? `<div class="subscription-download-row"><label for="subscription-format">下载格式</label><select id="subscription-format"><option value="clash">Clash / Mihomo</option><option value="v2ray">V2Ray</option></select><a id="subscription-download" class="inline-link" data-url="${esc(url)}" href="${esc(url + \'?format=clash\')}" download>下载</a></div>` : \'\';\n  const warning = data.subscription_enabled === false ? \'订阅已失效\' : data.subscription_expired ? \'订阅已过期\' : !data.enabled ? \'用户已禁用\' : data.quota_blocked ? \'流量额度已用尽\' : \'\';\n  modal(data.name + \' · 订阅\', `\n    <div class="subscription-summary"><span>${data.nodes_count} 个节点</span><span>${data.quota_period === \'monthly\' ? \'每月额度\' : \'累计额度\'}</span></div>\n    ${warning ? `<div class="notice">${warning}</div>` : \'\'}\n    <div class="detail-metrics"><div><span>已用</span><strong>${bytes(data.quota_used)}</strong></div><div><span>额度</span><strong>${data.quota_bytes ? bytes(data.quota_bytes) : \'不限\'}</strong></div><div><span>剩余</span><strong>${data.quota_remaining === null ? \'不限\' : bytes(data.quota_remaining)}</strong></div></div>\n    <div class="form-grid"><section class="subscription-link"><div class="copy-row"><strong>订阅链接</strong><button data-action="copy" data-target="sub-universal">复制链接</button></div><div class="code-box" id="sub-universal">${esc(url)}</div>${downloadRow}</section></div>\n    ${data.missing.length ? `<p class="form-help">以下入口缺少订阅信息，请更新节点端脚本并同步：${data.missing.map(esc).join(\'、\')}</p>` : \'\'}\n    ${data.quota_reset && data.quota_bytes ? `<p class="form-help">下次重置：${stamp(data.quota_reset)}（${tzName()}）</p>` : \'\'}\n    <form id="subscription-form" data-id="${esc(data.id)}" class="form-grid subscription-settings">\n      <div class="form-row"><label>订阅名称<input name="subscription_name" value="${esc(data.subscription_name || \'plzquick\')}" maxlength="80" required></label><label>过期时间（本机时区）<input name="subscription_expires_at" type="datetime-local" value="${localDateTime(data.subscription_expires_at)}"></label></div>\n      <label class="checkbox-label"><input name="subscription_enabled" type="checkbox" ${data.subscription_enabled !== false ? \'checked\' : \'\'}>启用订阅链接</label>\n      <div class="form-footer"><button type="button" class="danger" data-action="invalidate-subscription" data-id="${esc(data.id)}" ${data.subscription_enabled === false ? \'disabled\' : \'\'}>立即失效</button><button type="submit" class="primary">保存设置</button></div>\n    </form>\n    <p class="form-help">到期或失效仅停止订阅更新，已导入节点仍可连接；停用用户可撤销连接授权。</p>\n    <div class="form-footer"><button class="danger" data-action="reset-subscription" data-id="${esc(data.id)}">重置订阅链接</button><button data-action="close-modal">关闭</button></div>`);\n}\n\nasync function showSubscription(uid, update = null) {\n  clearSubscription();\n  const task = { controller: new AbortController(), epoch: state.epoch };\n  state.subscriptionTask = task;\n  if (!update) modal(\'用户订阅\', \'<p role="status">正在读取订阅…</p>\');\n  try {\n    const body = update === true ? { reset: true } : update;\n    const data = await api(\'/api/admin/users/\' + encodeURIComponent(uid) + \'/subscription\', body ? \'POST\' : \'GET\', body || undefined, { signal: task.controller.signal });\n    if (state.subscriptionTask !== task || task.epoch !== state.epoch || !$(\'modal\').open) return false;\n    renderSubscription(data);\n    state.subscriptions = state.subscriptions.map(item => item.id === uid ? data : item);\n    if (state.view === \'subscriptions\') renderSubscriptions(true);\n    return true;\n  } catch (error) {\n    if (error.name !== \'AbortError\' && state.subscriptionTask === task && $(\'modal\').open) toast(error.message, true);\n    return false;\n  } finally {\n    if (state.subscriptionTask === task) state.subscriptionTask = null;\n  }\n}\n\nfunction userForm(user = null) {\n  const active = state.nodes.filter(n => n.status === \'active\');\n  modal(user ? \'编辑用户\' : \'新增用户\', `<form id="user-form" class="form-grid" data-id="${esc(user?.id || \'\')}">\n    <label>用户名<input name="name" value="${esc(user?.name || \'\')}" pattern="[A-Za-z0-9]{1,32}" maxlength="32" required placeholder="例如 alice"><p class="form-help">1–32 位英文字母或数字。</p></label>\n    <div class="form-row">\n      <label>UUID<div class="password-wrap"><input id="user-uuid" name="uuid" type="password" value="${esc(user?.uuid || \'\')}" autocomplete="off" placeholder="留空自动生成"><button type="button" data-action="show-secret" data-target="user-uuid">显示</button></div></label>\n      <label>TUIC 密码<div class="password-wrap"><input id="user-tuic" name="tuic_pass" type="password" value="${esc(user?.tuic_pass || \'\')}" autocomplete="off" placeholder="留空自动生成"><button type="button" data-action="show-secret" data-target="user-tuic">显示</button></div></label>\n    </div>\n    <div class="form-row">\n      <label>SS-2022 用户密钥<div class="password-wrap"><input id="user-ss2022" name="ss2022_pass" type="password" value="${esc(user?.ss2022_pass || \'\')}" autocomplete="off" placeholder="留空自动生成"><button type="button" data-action="show-secret" data-target="user-ss2022">显示</button></div></label>\n      <label>Snell UserKey<div class="password-wrap"><input id="user-snell" name="snell_userkey" type="password" value="${esc(user?.snell_userkey || \'\')}" autocomplete="off" placeholder="留空自动生成"><button type="button" data-action="show-secret" data-target="user-snell">显示</button></div></label>\n    </div>\n    <div class="form-row">\n      <label>流量额度（GiB）<input name="quota_gib" type="number" min="0" max="8388607" step="any" required value="${Number(user?.quota_bytes || 0) / 1073741824}"></label>\n      <label>额度周期<select name="quota_period"><option value="monthly" ${!user || user.quota_period === \'monthly\' ? \'selected\' : \'\'}>每月重置</option><option value="total" ${user?.quota_period === \'total\' ? \'selected\' : \'\'}>累计总额</option></select></label>\n    </div>\n    <p class="form-help">上传＋下载合计，0 为不限额。</p>\n    <label class="checkbox-label"><input name="enabled" type="checkbox" ${!user || user.enabled ? \'checked\' : \'\'}>启用此用户</label>\n    <div><label>授权服务器</label><div class="node-choice">${active.length ? active.map(n => `<label><input type="checkbox" name="node_ids" value="${n.id}" ${user?.node_ids.includes(n.id) ? \'checked\' : \'\'}>${esc(n.name)}<small>${n.online ? \'在线\' : \'离线\'}</small></label>`).join(\'\') : \'<p class="muted small">暂无服务器，可稍后授权。</p>\'}</div></div>\n    ${user ? \'<p class="inline-note">修改认证资料后，需同步更新客户端。</p>\' : \'\'}\n    <div class="form-footer">${user ? `<button type="button" class="danger" data-action="reset-user" data-id="${user.id}">重置认证凭据</button>` : \'\'}<button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">保存用户</button></div>\n  </form>`);\n}\n\nfunction newNode() {\n  modal(\'添加服务器\', `<form id="node-form" class="form-grid"><label>服务器名称<input name="name" required maxlength="80" placeholder="例如 香港 01"></label><p class="inline-note">接入码 10 分钟内有效。</p><div class="form-footer"><button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">生成连接信息</button></div></form>`);\n}\n\nfunction showJoin(data) {\n  const connectLine = (state.session.origin || location.origin).replace(/\\/$/, \'\') + \'|\' + data.join_code;\n  modal(\'连接 \' + data.name, `<div class="form-grid"><div><div class="copy-row"><span>一键连接信息</span><button class="primary" data-action="copy" data-target="join-line">复制整句</button></div><div id="join-line" class="code-box">${esc(connectLine)}</div><p class="form-help">有效期至 ${stamp(data.expires_at)}（${tzName()}）。</p></div><div class="inline-note">在节点执行 <strong>sb</strong> →「中控连接管理」→选择连接，粘贴上方连接信息。</div><div class="form-footer"><button class="primary" data-action="join-done">完成</button></div></div>`);\n}\n\nfunction renameNode(node) {\n  if (!node) return;\n  modal(\'修改服务器名称\', `<form id="rename-node-form" data-id="${esc(node.id)}" class="form-grid"><label>服务器名称<input name="name" value="${esc(node.name)}" maxlength="80" required autofocus></label><div class="form-footer"><button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">保存名称</button></div></form>`);\n}\n\nfunction renderTraffic(user, data) {\n  const period = data.period;\n  modal((user?.name || \'用户\') + \' · 月度流量\', `\n    <div class="traffic-toolbar"><div><h3>${monthLabel(period.month)}</h3><p>${tzName()}</p></div><label class="month-picker">统计月份<select id="traffic-month" aria-label="详情统计月份">${monthOptions(period)}</select></label></div>\n    <p id="traffic-status" class="form-error" role="status" hidden></p>\n    <div id="traffic-data">\n      <div class="detail-metrics"><div><span>月度上传</span><strong class="traffic-up">${bytes(period.up)}</strong></div><div><span>月度下载</span><strong class="traffic-down">${bytes(period.down)}</strong></div><div><span>月度合计</span><strong>${bytes(period.total)}</strong></div></div>\n      <div class="card-head"><div><h3>每日流量</h3></div></div><div id="detail-chart"></div>\n      <div class="section-header"><h3>服务器流量</h3></div>\n      ${data.by_node.length ? `<div class="table-scroll"><table><thead><tr><th>服务器</th><th>上传</th><th>下载</th><th>合计</th></tr></thead><tbody>${data.by_node.map(node => `<tr><td>${esc(node.name)}</td><td class="traffic-up">${bytes(node.up)}</td><td class="traffic-down">${bytes(node.down)}</td><td><strong>${bytes(node.total)}</strong></td></tr>`).join(\'\')}</tbody></table></div>` : \'<p class="muted small">此月没有上报记录。</p>\'}\n      ${periodNote(period)}<p class="form-help">历史累计：上传 ${bytes(data.lifetime.up)} · 下载 ${bytes(data.lifetime.down)} · 合计 ${bytes(data.lifetime.total)}。</p>\n    </div>`, true);\n  const today = stamp(Date.now() / 1000).slice(0, 10);\n  drawChart(\'detail-chart\', data.daily.filter(row => row.date <= today), true);\n}\n\nasync function showTraffic(uid, selectedMonth) {\n  selectedMonth = selectedMonth || (state.view === \'users\' ? state.userMonth : \'\') || \'latest\';\n  state.trafficTask?.controller.abort();\n  const task = { uid, controller: new AbortController(), epoch: state.epoch };\n  state.trafficTask = task;\n  const user = state.users.find(u => u.id === uid);\n  if (state.trafficUser !== uid || !$(\'modal\').open) modal((user?.name || \'用户\') + \' · 月度流量\', \'<p id="traffic-status" role="status">正在读取流量…</p>\', true);\n  state.trafficUser = uid;\n  const status = $(\'traffic-status\');\n  if (status) { status.hidden = false; status.textContent = \'正在读取流量…\'; }\n  if ($(\'traffic-data\')) $(\'traffic-data\').hidden = true;\n  try {\n    const data = await api(\'/api/admin/traffic?user_id=\' + encodeURIComponent(uid) + \'&month=\' + encodeURIComponent(selectedMonth), \'GET\', undefined, { signal: task.controller.signal });\n    if (task !== state.trafficTask || task.epoch !== state.epoch || !$(\'modal\').open) return false;\n    if (Number.isFinite(data.timezone_offset)) state.settings.timezone_offset = data.timezone_offset;\n    renderTraffic(user, data);\n    return true;\n  } catch (error) {\n    if (error.name !== \'AbortError\' && task === state.trafficTask && $(\'modal\').open && $(\'traffic-status\')) {\n      $(\'traffic-status\').hidden = false;\n      $(\'traffic-status\').textContent = error.message;\n    }\n    return false;\n  } finally {\n    if (state.trafficTask === task) state.trafficTask = null;\n  }\n}\n\nfunction nodeDetail(n) {\n  modal(n.name + \' · 详情\', `<div class="form-grid">\n    <div>${nodeBadge(n)}</div>\n    <div class="node-line"><span>服务器 ID</span><b class="mono">${esc(n.id)}</b></div>\n    <div class="node-line"><span>主机名</span><b>${esc(n.hostname || \'—\')}</b></div>\n    <div class="node-line"><span>Agent 版本</span><b>${esc(n.agent_version || \'—\')}</b></div>\n    <div class="node-line"><span>最后心跳</span><b>${stamp(n.last_seen)}</b></div>\n    <div class="node-line"><span>已应用 / 目标版本</span><b>${n.applied_revision} / ${n.revision}</b></div>\n    ${n.last_error ? `<div class="node-error">${esc(n.last_error)}</div>` : \'\'}\n    <div><h3>注册时的入口信息</h3>${n.inbounds.length ? `<div class="table-scroll"><table><thead><tr><th>名称</th><th>类型</th><th>端口</th></tr></thead><tbody>${n.inbounds.map(i => `<tr><td>${esc(i.name)}</td><td>${esc(i.type)}</td><td>${Number(i.port)}</td></tr>`).join(\'\')}</tbody></table></div>` : \'<p class="muted small">注册时没有入口节点。</p>\'}</div>\n    ${[\'revoked\', \'detached\'].includes(n.status) ? \'<p class="inline-note">中控已停止接受此服务器的同步。服务器上保留的代理配置可能仍在运行，需在节点本机确认。</p>\' : \'\'}\n    <div class="form-footer"><button data-action="close-modal">关闭</button></div>\n  </div>`);\n}\n\nasync function handleUIAction(key, button) {\n  if (key === \'show-secret\') {\n    const input = $(button.dataset.target);\n    input.type = input.type === \'password\' ? \'text\' : \'password\';\n    button.textContent = input.type === \'password\' ? \'显示\' : \'隐藏\';\n  } else if (key === \'copy\') {\n    const target = $(button.dataset.target);\n    try {\n      await navigator.clipboard.writeText(target.textContent);\n      toast(\'已复制\');\n    } catch {\n      const range = document.createRange();\n      range.selectNodeContents(target);\n      const selection = getSelection();\n      selection.removeAllRanges();\n      selection.addRange(range);\n      toast(\'已选中，请使用系统复制命令\');\n    }\n  } else if (key === \'close-modal\') {\n    closeModal();\n  } else if (key === \'join-done\') {\n    closeModal();\n    setView(\'nodes\');\n  }\n}\n\nasync function handleUserAction(key, id) {\n  if (key === \'new-user\') {\n    state.nodes = (await api(\'/api/admin/nodes\')).nodes;\n    userForm();\n  } else if (key === \'edit-user\' || key === \'quota-user\') {\n    const [user, nodes] = await Promise.all([api(\'/api/admin/users/\' + id), api(\'/api/admin/nodes\')]);\n    state.nodes = nodes.nodes;\n    userForm(user);\n    if (key === \'quota-user\') document.querySelector(\'#user-form input[name="quota_gib"]\')?.focus();\n  } else if (key === \'activity-user\') {\n    state.activityFilter = { ...state.activityFilter, user_id: id };\n    state.activity = null;\n    await setView(\'activity\');\n  } else if (key === \'traffic\') {\n    await showTraffic(id);\n  } else if (key === \'toggle-user\') {\n    const u = state.users.find(x => x.id === id);\n    if (!u.enabled || confirm(\'禁用 \' + u.name + \'？\')) {\n      await api(\'/api/admin/users/\' + id, \'POST\', { enabled: !u.enabled });\n      toast(\'用户状态已保存\');\n      await refresh(true);\n      followSync();\n    }\n  } else if (key === \'delete-user\') {\n    const u = state.users.find(x => x.id === id);\n    if (confirm(\'彻底删除 \' + u.name + \'？用户、流量记录和订阅链接将一并清除。\')) {\n      await api(\'/api/admin/users/\' + id, \'DELETE\', {});\n      toast(\'用户和相关数据已删除\');\n      await refresh(true);\n      followSync();\n    }\n  } else if (key === \'reset-user\') {\n    if (confirm(\'重置 UUID、TUIC 密码、SS-2022 密钥和 Snell UserKey？此用户所有客户端都需要更新认证资料。\')) {\n      await api(\'/api/admin/users/\' + id, \'POST\', { reset_credentials: true });\n      userForm(await api(\'/api/admin/users/\' + id));\n      toast(\'认证凭据已重置，请更新客户端\');\n      await refresh(true);\n    }\n  }\n}\n\nasync function handleSubscriptionAction(key, id) {\n  if (key === \'subscription\') await showSubscription(id);\n  else if (key === \'reset-subscription\' && confirm(\'重置后旧订阅链接立即失效，继续？\')) await showSubscription(id, true);\n  else if (key === \'invalidate-subscription\' && await showSubscription(id, { subscription_enabled: false })) toast(\'订阅链接已失效\');\n}\n\nasync function handleNodeAction(key, id) {\n  if (key === \'new-node\') newNode();\n  else if (key === \'join-code\') showJoin(await api(\'/api/admin/nodes/\' + id + \'/join-code\', \'POST\', {}));\n  else if (key === \'rename-node\') renameNode(state.nodes.find(n => n.id === id));\n  else if (key === \'node-detail\') nodeDetail(state.nodes.find(n => n.id === id));\n  else {\n    const changes = {\n      \'delete-node\': [\'\', \'归档并撤销此服务器授权？保留历史流量。离线代理可能仍在运行。\'],\n      \'restore-node\': [\'restore\', \'恢复为未绑定服务器？需要重新签发接入码。\'],\n      \'revoke-node\': [\'revoke\', \'解绑并停用此服务器授权？保留历史流量。离线代理可能仍在运行。\'],\n    };\n    const [sub, tip] = changes[key];\n    if (!confirm(tip)) return;\n    await api(\'/api/admin/nodes/\' + id + (sub ? \'/\' + sub : \'\'), sub ? \'POST\' : \'DELETE\', {});\n    toast(\'操作已提交\');\n    await refresh(true);\n  }\n}\n\nasync function handleUpdateAction(key) {\n  const box = $(\'update-status\');\n  if (key === \'check-update\') {\n    if (box) box.innerHTML = \'<p class="form-help">正在连接远端检查最新版本…</p>\';\n    state.updateInfo = await api(\'/api/admin/update/check\');\n    if (box) box.innerHTML = renderUpdateStatus();\n    const apply = document.querySelector(\'[data-action="apply-update"]\');\n    if (apply) {\n      apply.disabled = !state.updateInfo.can_write;\n      apply.textContent = state.updateInfo.same_content ? \'强制重新安装\' : \'立即更新并重启\';\n    }\n    toast(state.updateInfo.same_content ? \'当前已是最新版本\' : \'发现新版本 v\' + state.updateInfo.remote_version);\n    return;\n  }\n  const info = state.updateInfo;\n  if (!info) throw new Error(\'请先点击「检查更新」\');\n  const tip = info.same_content\n    ? \'远端与当前一致，确认强制重新安装并重启中控服务？\'\n    : `确认将中控从 v${info.current_version} 更新到 v${info.remote_version} 并重启服务？数据库会完整保留。`;\n  if (!confirm(tip)) return;\n  if (box) box.innerHTML = \'<p class="form-help">正在下载、自检并应用更新…</p>\';\n  const res = await api(\'/api/admin/update/apply\', \'POST\', { expected_sha256: info.remote_sha256 });\n  toast(\'更新已写入，正在重启中控服务…\');\n  if (box) box.innerHTML = `<p class="form-help">已更新至 v${esc(res.new_version)}，正在等待服务重启恢复…</p>`;\n  for (let i = 0; i < 25; i++) {\n    await new Promise(r => setTimeout(r, 800));\n    const hc = new AbortController();\n    const ht = setTimeout(() => hc.abort(), 3000);\n    try {\n      const h = await fetch(\'/healthz\', { cache: \'no-store\', signal: hc.signal });\n      if (h.ok) {\n        const status = await h.json();\n        if (status.instance && status.instance !== res.instance && status.version === res.new_version) {\n          location.reload();\n          return;\n        }\n      }\n    } catch {\n      // Waiting for service restart.\n    } finally {\n      clearTimeout(ht);\n    }\n  }\n  if (box) box.textContent = \'未确认新进程。请检查中控服务日志和 /healthz 返回的版本 \' + res.new_version;\n  toast(\'服务重启尚未确认\', true);\n}\n\nasync function action(button) {\n  const key = button.dataset.action;\n  const id = button.dataset.id;\n  if (!key) return;\n  if ([\'show-secret\', \'copy\', \'close-modal\', \'join-done\'].includes(key)) {\n    await handleUIAction(key, button);\n    return;\n  }\n  button.disabled = true;\n  try {\n    if (key === \'refresh\' && await refresh(true)) toast(\'已刷新\');\n    else if ([\'new-user\', \'edit-user\', \'quota-user\', \'activity-user\', \'traffic\', \'toggle-user\', \'delete-user\', \'reset-user\'].includes(key)) await handleUserAction(key, id);\n    else if ([\'subscription\', \'reset-subscription\', \'invalidate-subscription\'].includes(key)) await handleSubscriptionAction(key, id);\n    else if ([\'new-node\', \'join-code\', \'rename-node\', \'node-detail\', \'delete-node\', \'restore-node\', \'revoke-node\'].includes(key)) await handleNodeAction(key, id);\n    else if ([\'check-update\', \'apply-update\'].includes(key)) await handleUpdateAction(key);\n  } catch (error) {\n    if (error.name !== \'AbortError\') toast(error.message, true);\n  } finally {\n    button.disabled = false;\n  }\n}\n\nasync function submitLoginForm(form, data) {\n  $(\'login-error\').textContent = \'\';\n  state.session = await api(\'/api/auth/login\', \'POST\', { username: data.get(\'username\'), password: data.get(\'password\') });\n  state.session.origin = location.origin;\n  form.reset();\n  showApp();\n  await refresh(true);\n}\n\nasync function submitUserForm(form, data) {\n  const gib = Number(data.get(\'quota_gib\'));\n  const quota = Math.round(gib * 1073741824);\n  if (!Number.isFinite(gib) || gib < 0 || !Number.isSafeInteger(quota)) throw new Error(\'请输入有效的流量额度\');\n  const body = {\n    quota_bytes: quota,\n    quota_period: data.get(\'quota_period\') || \'monthly\',\n    name: data.get(\'name\'),\n    uuid: data.get(\'uuid\'),\n    tuic_pass: data.get(\'tuic_pass\'),\n    ss2022_pass: data.get(\'ss2022_pass\'),\n    snell_userkey: data.get(\'snell_userkey\'),\n    enabled: data.has(\'enabled\'),\n    node_ids: data.getAll(\'node_ids\'),\n  };\n  const result = await api(\'/api/admin/users\' + (form.dataset.id ? \'/\' + form.dataset.id : \'\'), \'POST\', body);\n  closeModal();\n  toast(result.requires_sync ? \'设置已提交，节点将在约 60 秒内自动同步\' : \'用户设置已保存\');\n  await refresh(true);\n}\n\nasync function submitSubscriptionForm(form, data) {\n  const expiration = data.get(\'subscription_expires_at\');\n  const expires = expiration ? Math.floor(new Date(expiration).getTime() / 1000) : 0;\n  if (!Number.isSafeInteger(expires) || expires < 0) throw new Error(\'请输入有效的过期时间\');\n  const ok = await showSubscription(form.dataset.id, {\n    subscription_name: data.get(\'subscription_name\'),\n    subscription_enabled: data.has(\'subscription_enabled\'),\n    subscription_expires_at: expires,\n  });\n  if (ok) toast(\'订阅设置已保存\');\n}\n\nasync function submitSettingsForm(form, data) {\n  if (form.id === \'password-form\') {\n    if (data.get(\'new_password\') !== data.get(\'confirm_password\')) throw new Error(\'两次输入的新密码不一致\');\n    await api(\'/api/admin/password\', \'POST\', { old_password: data.get(\'old_password\'), new_password: data.get(\'new_password\') });\n    showLogin();\n    toast(\'密码已更新，请重新登录\');\n  } else if (form.id === \'timezone-form\') {\n    const offset = Number(data.get(\'timezone_offset\'));\n    await api(\'/api/admin/settings\', \'POST\', { timezone_offset: offset });\n    state.settings = { ...state.settings, timezone_offset: offset };\n    state.settingsLoaded = true;\n    state.settingsDirty = Number(form.elements.namedItem(\'timezone_offset\').value) !== offset;\n    toast(\'统计时区已更新\');\n    await refresh(true);\n  } else if (form.id === \'activity-retention-form\') {\n    const body = { activity_retention_days: Number(data.get(\'activity_retention_days\')) };\n    await api(\'/api/admin/settings\', \'POST\', body);\n    state.settings = { ...state.settings, ...body };\n    state.activityRetentionDirty = Number(form.elements.namedItem(\'activity_retention_days\').value) !== body.activity_retention_days;\n    toast(\'行为保留期限已保存\');\n  } else if (form.id === \'subscription-template-form\') {\n    const body = { node_name_template: data.get(\'node_name_template\'), clash_template: data.get(\'clash_template\') };\n    await api(\'/api/admin/settings\', \'POST\', body);\n    state.settings = { ...state.settings, ...body };\n    state.settingsLoaded = true;\n    state.templatesDirty = false;\n    toast(\'订阅模板已保存\');\n  }\n}\n\nasync function handleFormSubmit(event) {\n  const form = event.target;\n  const known = [\'login-form\', \'user-form\', \'node-form\', \'rename-node-form\', \'password-form\', \'timezone-form\', \'subscription-form\', \'subscription-template-form\', \'activity-filter-form\', \'activity-retention-form\'];\n  if (!known.includes(form.id)) return;\n  event.preventDefault();\n  const submit = form.querySelector(\'button[type="submit"]\');\n  if (submit) submit.disabled = true;\n  try {\n    const data = new FormData(form);\n    if (form.id === \'login-form\') await submitLoginForm(form, data);\n    else if (form.id === \'user-form\') await submitUserForm(form, data);\n    else if (form.id === \'subscription-form\') await submitSubscriptionForm(form, data);\n    else if (form.id === \'activity-filter-form\') {\n      state.activityFilter = { user_id: data.get(\'user_id\') || \'\', node_id: data.get(\'node_id\') || \'\', days: Number(data.get(\'days\')), q: data.get(\'q\') || \'\' };\n      await refresh(true);\n    } else if (form.id === \'node-form\') {\n      showJoin(await api(\'/api/admin/nodes\', \'POST\', { name: data.get(\'name\') }));\n      await refresh(true);\n    } else if (form.id === \'rename-node-form\') {\n      await api(\'/api/admin/nodes/\' + form.dataset.id, \'POST\', { name: data.get(\'name\') });\n      closeModal();\n      toast(\'服务器名称已更新\');\n      await refresh(true);\n    } else {\n      await submitSettingsForm(form, data);\n    }\n  } catch (error) {\n    if (error.name !== \'AbortError\') {\n      if (form.id === \'login-form\') $(\'login-error\').textContent = error.message;\n      else toast(error.message, true);\n    }\n  } finally {\n    if (submit) submit.disabled = false;\n  }\n}\n\ndocument.addEventListener(\'click\', event => {\n  const button = event.target.closest(\'button\');\n  if (!button) return;\n  if (button.dataset.view) {\n    setView(button.dataset.view);\n    return;\n  }\n  if (button.dataset.action) action(button);\n});\n\ndocument.addEventListener(\'submit\', handleFormSubmit);\n\n$(\'logout\').addEventListener(\'click\', async () => {\n  try {\n    await api(\'/api/auth/logout\', \'POST\', {});\n    showLogin();\n  } catch (error) {\n    if (error.name !== \'AbortError\') toast(error.message, true);\n  }\n});\n\n$(\'close-modal\').addEventListener(\'click\', closeModal);\n$(\'modal\').addEventListener(\'click\', e => {\n  if (e.target === $(\'modal\')) {\n    const r = $(\'modal\').getBoundingClientRect();\n    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) closeModal();\n  }\n});\n\n$(\'search\').addEventListener(\'input\', () => {\n  if (state.view === \'users\') renderUsers();\n  else if (state.view === \'subscriptions\') renderSubscriptions(true);\n  else renderNodes();\n});\n\nwindow.addEventListener(\'hashchange\', () => {\n  const view = location.hash.slice(1);\n  if (state.session && views[view] && view !== state.view) setView(view);\n});\n\nlet chartResizeTimer;\nwindow.addEventListener(\'resize\', () => {\n  clearTimeout(chartResizeTimer);\n  chartResizeTimer = setTimeout(() => {\n    for (const id of [\'overview-chart\', \'detail-chart\']) {\n      const chart = $(id);\n      if (chart?.chartRows) drawChart(id, chart.chartRows, chart.chartSplit);\n    }\n  }, 120);\n});\n\n$(\'modal\').addEventListener(\'close\', () => {\n  clearTraffic();\n  clearSubscription();\n});\n\ndocument.addEventListener(\'change\', event => {\n  if (event.target.id === \'user-month\') {\n    state.userMonth = event.target.value === state.userPeriod?.latest_month ? \'\' : event.target.value;\n    $(\'content\').classList.toggle(\'is-loading\', true);\n    refresh(true);\n  }\n  if (event.target.id === \'traffic-month\' && state.trafficUser) showTraffic(state.trafficUser, event.target.value);\n  if (event.target.id === \'subscription-format\') {\n    const link = $(\'subscription-download\');\n    if (link) link.href = link.dataset.url + \'?format=\' + encodeURIComponent(event.target.value);\n  }\n});\n\ndocument.addEventListener(\'input\', event => {\n  if (event.target.form?.id === \'timezone-form\') state.settingsDirty = true;\n  if (event.target.form?.id === \'activity-retention-form\') state.activityRetentionDirty = true;\n  if (event.target.form?.id === \'subscription-template-form\') state.templatesDirty = true;\n});\n\ndocument.addEventListener(\'visibilitychange\', () => {\n  if (document.hidden) {\n    state.refreshTask?.controller.abort();\n    clearSyncFollowup();\n  } else if (!$(\'modal\').open && state.view !== \'settings\') {\n    refresh(true);\n  }\n});\n\n(async () => {\n  try {\n    state.session = await api(\'/api/admin/session\');\n    showApp();\n    await refresh(true);\n  } catch (error) {\n    if (error.name !== \'AbortError\') showLogin();\n  }\n})();\n\nsetInterval(() => refresh(false), REFRESH_MS);\n'

# === center/http_server.py ===
class CenterServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, store, origin, dev=False, workers=24, update_url=DEFAULT_UPDATE_URL):
        self.store, self.origin, self.dev = store, origin.rstrip("/"), dev
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.public = urllib.parse.urlsplit(self.origin)
        self.worker_slots = threading.BoundedSemaphore(workers)
        self.request_context = threading.local()
        self.password_slots = threading.BoundedSemaphore(2)
        self.login_limiter = RateLimiter()
        self.public_limiter = RateLimiter()
        self.stop_event = threading.Event()
        self.updater = Updater(Path(__file__).resolve(), update_url, dev=dev)
        self.instance = secrets.token_hex(12)
        self.restart_requested = False
        self._active_lock = threading.Lock()
        self._active_requests = 0
        self._active_idle = threading.Condition(self._active_lock)
        super().__init__(address, Handler)
        self._maintainer = threading.Thread(target=self._maintain_loop, name="center-maintain", daemon=True)
        self._maintainer.start()

    def _maintain_loop(self):
        try:
            while not self.stop_event.wait(600):
                with contextlib.suppress(Exception):
                    self.store.maintain()
        finally:
            self.store.close_current_thread()

    def begin_shutdown(self):
        self.stop_event.set()

    def drain(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        with self._active_idle:
            while self._active_requests > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._active_idle.wait(remaining)

    def schedule_restart(self):
        self.restart_requested = True
        def _do_shutdown():
            time.sleep(0.4)
            self.begin_shutdown()
            self.shutdown()
        threading.Thread(target=_do_shutdown, name="center-restart", daemon=True).start()

    def server_close(self):
        self.begin_shutdown()
        super().server_close()

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(12)
        return request, address

    def process_request(self, request, client_address):
        if not self.worker_slots.acquire(blocking=False):
            with contextlib.suppress(OSError):
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 2\r\n\r\n")
            self.shutdown_request(request)
            return
        with self._active_lock:
            self._active_requests += 1
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._active_idle:
                self._active_requests = max(0, self._active_requests - 1)
                if self._active_requests == 0:
                    self._active_idle.notify_all()
            self.worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        self.request_context.worker_reserved = True
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.store.close_current_thread()
            self.release_worker_slot()
            with self._active_idle:
                self._active_requests = max(0, self._active_requests - 1)
                if self._active_requests == 0:
                    self._active_idle.notify_all()

    def release_worker_slot(self):
        if getattr(self.request_context, "worker_reserved", False):
            self.request_context.worker_reserved = False
            self.worker_slots.release()

    def handle_error(self, request, client_address):
        LOG.warning("请求中断或内部异常（客户端 %s）", client_address[0])


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CenterPanel"
    sys_version = ""

    def log_message(self, format, *args):
        # Do not log request paths, tokens, cookies, query strings, or submitted secrets.
        if args and isinstance(args[0], str) and " 5" in args[0]:
            LOG.warning("HTTP 请求失败")

    def send_error(self, code, message=None, explain=None):
        self.respond(code, {"error": "请求格式不合法"})

    def respond(self, status, value, headers=None, content_type="application/json; charset=utf-8"):
        body = value if isinstance(value, bytes) else canonical(value).encode("utf-8")
        self.response_headers(status, len(body), content_type, headers)
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    def response_headers(self, status, length, content_type, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store, private")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if not self.server.dev:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Connection", "close")
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        self.close_connection = True

    def respond_file(self, path, filename):
        with path.open("rb") as source:
            self.response_headers(200, os.fstat(source.fileno()).st_size, "application/octet-stream", {"Content-Disposition": 'attachment; filename="' + filename + '"'})
            if self.command != "HEAD":
                while True:
                    chunk = source.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)

    @staticmethod
    def _local_health_host(host_header):
        value = host_header.strip()
        if not value or any(c.isspace() for c in value):
            return False
        try:
            parsed = urllib.parse.urlsplit("http://" + value)
            port = parsed.port
        except ValueError:
            return False
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            return False
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            return False
        if port is not None and not 1 <= port <= 65535:
            return False
        expected = f"[{host}]" if ":" in host else host
        if port is not None:
            expected += f":{port}"
        return value.lower() == expected

    def validate_request(self):
        if len(self.path) > 2048 or sum(len(k) + len(v) for k, v in self.headers.items()) > 16384:
            raise APIError(431, "请求头过大")
        if len(self.headers.get_all("Host", [])) != 1:
            raise APIError(400, "Host 请求头不合法")
        if self.headers.get("Host", "").lower() != self.server.public.netloc.lower():
            # Health probe is intentionally allowed locally without the public Host header.
            if not (self.path == "/healthz" and self._local_health_host(self.headers.get("Host", ""))):
                raise APIError(400, "域名不匹配，请使用已配置的中控域名访问")
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.scheme or parsed.netloc or "\\" in parsed.path or "%2f" in parsed.path.lower() or "%5c" in parsed.path.lower():
            raise APIError(400, "请求路径不合法")
        return parsed

    def body(self):
        if self.headers.get("Transfer-Encoding"):
            raise APIError(400, "不支持分块请求体，请发送 Content-Length")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise APIError(411, "缺少有效的 Content-Length")
        length = int(lengths[0])
        if length > MAX_BODY:
            raise APIError(413, "请求体过大")
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            raise APIError(415, "请使用 application/json")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise APIError(400, "请求体不完整")
        try:
            value = json.loads(raw.decode("utf-8"), parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, UnicodeError, RecursionError):
            raise APIError(400, "JSON 格式不正确")
        if not isinstance(value, dict):
            raise APIError(400, "请求体必须是 JSON 对象")
        return value

    def token(self):
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or not values[0].startswith("Bearer "):
            raise APIError(401, "缺少节点令牌")
        return values[0][7:]

    def cookie_token(self):
        try:
            cookie = http.cookies.SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            return cookie[COOKIE_NAME].value if COOKIE_NAME in cookie else ""
        except http.cookies.CookieError:
            return ""

    def require_origin(self):
        if self.headers.get("Origin", "") != self.server.origin:
            raise APIError(403, "请求来源不匹配，请刷新页面后重试")

    def admin(self, mutate=False):
        session = self.server.store.session(self.cookie_token())
        if mutate:
            self.require_origin()
            if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), session["csrf"]):
                raise APIError(403, "页面校验已失效，请刷新页面后重试")
        return session

    def cookie_header(self, token, clear=False):
        value = f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={0 if clear else SESSION_SECONDS}"
        if not self.server.dev:
            value += "; Secure"
        return value

    def client_ip(self):
        # Only the trusted, same-host reverse proxy may supply X-Real-IP.
        address = self.client_address[0]
        if ipaddress.ip_address(address).is_loopback:
            forwarded = self.headers.get("X-Real-IP", "")
            try:
                address = str(ipaddress.ip_address(forwarded))
            except ValueError:
                pass
        return address

    def client_key(self, username):
        return self.client_ip() + "|" + username.lower()

    def do_GET(self):
        self.dispatch("GET")

    def do_HEAD(self):
        self.dispatch("HEAD")

    def do_POST(self):
        self.dispatch("POST")

    def do_DELETE(self):
        self.dispatch("DELETE")

    def dispatch(self, method):
        try:
            parsed = self.validate_request()
            path, store = parsed.path, self.server.store
            if method in ("GET", "HEAD"):
                if path == "/healthz":
                    return self.respond(200, {"ok": True, "version": VERSION, "instance": self.server.instance})
                if path in ("/", "/login"):
                    return self.respond(200, HTML.encode("utf-8"), content_type="text/html; charset=utf-8")
                if path == "/assets/app.css":
                    return self.respond(200, CSS.encode("utf-8"), content_type="text/css; charset=utf-8")
                if path == "/assets/app.js":
                    return self.respond(200, JS.encode("utf-8"), content_type="text/javascript; charset=utf-8")
                if path == "/favicon.svg":
                    return self.respond(200, SITE_ICON_SVG.encode("utf-8"), content_type="image/svg+xml")
                if path == "/favicon.ico":
                    return self.respond(200, SITE_ICON_ICO, content_type="image/x-icon")
                subscription = re.fullmatch(r"/sub/([A-Za-z0-9_-]{32,256})(?:/(clash|v2ray))?/?", path)
                if subscription:
                    ip = self.client_ip()
                    self.server.public_limiter.check("sub|" + ip, ip)
                    token, kind = subscription.groups()
                    formats = urllib.parse.parse_qs(parsed.query, keep_blank_values=True).get("format", [])
                    if len(formats) > 1 or (kind and formats and formats[0] != kind):
                        raise APIError(400, "请只指定一种订阅格式")
                    kind = kind or (formats[0] if formats else None)
                    body, content_type, headers = store.subscription(token, kind, self.headers.get("User-Agent", ""), self.headers.get("Accept", ""))
                    return self.respond(200, body, headers, content_type)
                session = self.admin()
                if path == "/api/admin/session":
                    return self.respond(200, {"username": session["username"], "csrf": session["csrf"], "version": VERSION, "origin": self.server.origin})
                if path == "/api/admin/overview":
                    return self.respond(200, store.overview())
                if path == "/api/admin/users":
                    query = urllib.parse.parse_qs(parsed.query)
                    return self.respond(200, store.list_users(query.get("month", [None])[0]))
                match = re.fullmatch(r"/api/admin/users/(u_[0-9a-f]{32})", path)
                if match:
                    return self.respond(200, store.user_detail(match[1]))
                match = re.fullmatch(r"/api/admin/users/(u_[0-9a-f]{32})/subscription", path)
                if match:
                    return self.respond(200, store.subscription_info(match[1]))
                if path == "/api/admin/nodes":
                    return self.respond(200, store.list_nodes())
                if path == "/api/admin/subscriptions":
                    return self.respond(200, store.list_subscriptions())
                if path == "/api/admin/activity":
                    return self.respond(200, store.activity(urllib.parse.parse_qs(parsed.query)))
                if path == "/api/admin/logs":
                    return self.respond(200, store.logs())
                if path == "/api/admin/settings":
                    return self.respond(200, store.settings())
                if path == "/api/admin/update/check":
                    return self.respond(200, self.server.updater.check())
                if path == "/api/admin/traffic":
                    query = urllib.parse.parse_qs(parsed.query)
                    try:
                        days = int(query.get("days", ["30"])[0])
                    except ValueError:
                        raise APIError(400, "日期范围不合法")
                    return self.respond(200, store.traffic(query.get("user_id", [None])[0], query.get("node_id", [None])[0], days, query.get("month", [None])[0]))
                if path == "/api/admin/backup":
                    with store.transaction() as db:
                        store.audit(db, session["username"], "center.backup", "导出数据库备份")
                    with store.backup() as backup_path:
                        return self.respond_file(backup_path, "center-panel-backup-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + ".db")
                raise APIError(404, "接口不存在")
            data = self.body()
            if path == "/api/auth/login" and method == "POST":
                self.require_origin()
                username = text_value(data.get("username"), "管理员名称", 1, 64)
                password = data.get("password")
                if not isinstance(password, str) or not 1 <= len(password) <= 256:
                    raise APIError(400, "请输入有效密码")
                ip = self.client_ip()
                key = self.client_key(username)
                self.server.login_limiter.check(key, ip)
                if not self.server.password_slots.acquire(blocking=False):
                    raise APIError(429, "正在处理其他登录请求，请稍后重试")
                try:
                    token, value = store.login(username, password)
                except APIError:
                    self.server.login_limiter.fail(key)
                    raise
                finally:
                    self.server.password_slots.release()
                self.server.login_limiter.success(key)
                return self.respond(200, value, {"Set-Cookie": self.cookie_header(token)})
            if method == "POST" and path == "/api/agent/join":
                ip = self.client_ip()
                self.server.public_limiter.check("agent_enroll|" + ip, ip)
                return self.respond(200, store.join(data))
            if method == "POST" and path == "/api/agent/sync":
                return self.respond(200, store.sync(data, self.token()))
            session = self.admin(mutate=True)
            actor = session["username"]
            if method == "POST" and path == "/api/auth/logout":
                store.logout(self.cookie_token())
                return self.respond(200, {"ok": True}, {"Set-Cookie": self.cookie_header("", clear=True)})
            if method == "POST" and path == "/api/admin/password":
                old = data.get("old_password")
                if not isinstance(old, str) or len(old) > 256:
                    raise APIError(400, "当前密码格式不正确")
                store.change_password(actor, old, data.get("new_password"))
                return self.respond(200, {"ok": True}, {"Set-Cookie": self.cookie_header("", clear=True)})
            if method == "POST" and path == "/api/admin/settings":
                return self.respond(200, store.save_settings(data, actor))
            if method == "POST" and path == "/api/admin/update/apply":
                result = self.server.updater.apply(store, actor, data.get("expected_sha256"))
                result["instance"] = self.server.instance
                self.respond(200, result)
                self.server.schedule_restart()
                return
            if method == "POST" and path == "/api/admin/nodes":
                return self.respond(201, store.create_node(data.get("name"), actor))
            match = re.fullmatch(r"/api/admin/nodes/(n_[0-9a-f]{32})", path)
            if match and method == "POST":
                return self.respond(200, store.rename_node(match[1], data.get("name"), actor))
            if match and method == "DELETE":
                return self.respond(200, store.delete_node(match[1], actor))
            match = re.fullmatch(r"/api/admin/nodes/(n_[0-9a-f]{32})/(revoke|restore|join-code)", path)
            if match and method == "POST":
                function = {"revoke": store.revoke_node, "restore": store.restore_node, "join-code": store.reissue_join}[match[2]]
                return self.respond(200, function(match[1], actor))
            if method == "POST" and path == "/api/admin/users":
                return self.respond(201, store.save_user(data, actor))
            match = re.fullmatch(r"/api/admin/users/(u_[0-9a-f]{32})/subscription", path)
            if match and method == "POST":
                reset = boolean(data.get("reset", False), "重置订阅链接")
                return self.respond(200, store.subscription_info(match[1], actor, reset, data))
            match = re.fullmatch(r"/api/admin/users/(u_[0-9a-f]{32})", path)
            if match and method == "POST":
                return self.respond(200, store.save_user(data, actor, match[1]))
            if match and method == "DELETE":
                return self.respond(200, store.delete_user(match[1], actor))
            raise APIError(404, "接口不存在")
        except APIError as exc:
            headers = {"Retry-After": "60"} if exc.status == 429 else None
            value = {"error": exc.message, "code": exc.code, **exc.detail}
            self.respond(exc.status, value, headers)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
            self.close_connection = True
        except sqlite3.IntegrityError:
            self.respond(409, {"error": "资料冲突，请刷新后重试"})
        except sqlite3.OperationalError:
            LOG.exception("数据库操作失败")
            self.respond(503, {"error": "数据库暂时不可用，请稍后重试；原请求可安全重试"})
        except Exception:
            LOG.exception("处理请求失败")
            self.respond(500, {"error": "服务暂时异常，请查看中控服务日志"})

# === center/cli.py ===
def normalize_origin(value, dev=False):
    parsed = urllib.parse.urlsplit(value)
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("--origin 必须是完整域名来源，不能包含路径、查询参数或认证资料")
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("--origin 必须包含 https://")
    try:
        parsed.port
    except ValueError:
        raise ValueError("--origin 端口不合法")
    if parsed.scheme != "https":
        if not dev or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("生产环境 --origin 必须使用 HTTPS；HTTP 仅允许 --dev 的本机地址")
    if dev and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("--dev 只能配合本机 origin，不能用于公网域名")
    return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")


CENTER_SERVICE_NAME = "singbox-center"
CENTER_SYSTEMD_PATH = Path(f"/etc/systemd/system/{CENTER_SERVICE_NAME}.service")
CENTER_OPENRC_PATH = Path(f"/etc/init.d/{CENTER_SERVICE_NAME}")
CENTER_PID_PATH = Path(f"/run/{CENTER_SERVICE_NAME}.pid")


def _detect_service_manager():
    if shutil.which("systemctl") and Path("/run/systemd/system").is_dir():
        return "systemd"
    if shutil.which("rc-service") and shutil.which("rc-update"):
        return "openrc"
    return "none"


def _systemd_uses_unit_start_limit():
    try:
        out = subprocess.check_output(["systemctl", "--version"], text=True, stderr=subprocess.DEVNULL, timeout=5)
        parts = out.splitlines()[0].split()
        if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) < 230:
            return False
    except (OSError, subprocess.SubprocessError, IndexError, ValueError):
        pass
    return True


def _reject_control_chars(value, label):
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{label} 不能包含控制字符")
    return value


def _systemd_quote(value):
    _reject_control_chars(value, "服务参数")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def _openrc_dq(value):
    _reject_control_chars(value, "服务参数")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


def _center_service_args(data_dir, host, port, origin, update_url=None):
    args = ["--data-dir", str(Path(data_dir).resolve()), "--host", host, "--port", str(port), "--origin", origin]
    if update_url and update_url != DEFAULT_UPDATE_URL:
        args.extend(["--update-url", update_url])
    return args


def render_center_systemd_unit(python_bin, script_path, data_dir, host, port, origin, update_url=None, unit_start_limit=True):
    exec_parts = [_systemd_quote(str(python_bin)), _systemd_quote(str(Path(script_path).resolve()))]
    exec_parts.extend(_systemd_quote(arg) for arg in _center_service_args(data_dir, host, port, origin, update_url))
    unit_limit = "StartLimitIntervalSec=0\n" if unit_start_limit else ""
    service_limit = "" if unit_start_limit else "StartLimitInterval=0\n"
    return (
        "[Unit]\n"
        "Description=sing-box center panel\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        f"{unit_limit}\n"
        "[Service]\n"
        "Type=simple\n"
        "User=root\n"
        "Group=root\n"
        "UMask=0077\n"
        f"ExecStart={' '.join(exec_parts)}\n"
        "Restart=always\n"
        "RestartSec=5s\n"
        f"{service_limit}"
        "TimeoutStopSec=15s\n"
        "NoNewPrivileges=true\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def render_center_openrc_script(python_bin, script_path, data_dir, host, port, origin, update_url=None, has_supervise=True):
    cmd_args = [str(Path(script_path).resolve()), *_center_service_args(data_dir, host, port, origin, update_url)]
    quoted_args = " ".join(shlex.quote(arg) for arg in cmd_args)
    if has_supervise:
        supervisor_block = 'supervisor="supervise-daemon"\nrespawn_delay=5\nrespawn_max=0\n'
    else:
        supervisor_block = 'command_background="yes"\n'
    log_path = str(Path(data_dir).resolve() / "center-panel.log")
    return (
        "#!/sbin/openrc-run\n"
        'description="sing-box center panel"\n'
        f"{supervisor_block}"
        f'command="{_openrc_dq(str(python_bin))}"\n'
        f'command_args="{_openrc_dq(quoted_args)}"\n'
        f'pidfile="{CENTER_PID_PATH}"\n'
        f'output_log="{_openrc_dq(log_path)}"\n'
        f'error_log="{_openrc_dq(log_path)}"\n'
        'umask="0077"\n'
        'retry="TERM/15/KILL/5"\n\n'
        "depend() {\n"
        "  need net\n"
        "  after firewall\n"
        "}\n"
    )


def _write_service_file(path, content, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)
        raise


def install_center_service(data_dir, host, port, origin, update_url=None):
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise ValueError("配置开机自启服务需要 root 权限")
    mgr = _detect_service_manager()
    if mgr == "none":
        raise ValueError("未检测到 systemd 或 OpenRC，无法自动配置开机自启服务")
    script_path = Path(__file__).resolve()
    python_bin = sys.executable or shutil.which("python3") or "python3"
    if mgr == "systemd":
        content = render_center_systemd_unit(
            python_bin, script_path, data_dir, host, port, origin, update_url,
            unit_start_limit=_systemd_uses_unit_start_limit(),
        )
        _write_service_file(CENTER_SYSTEMD_PATH, content, 0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "--now", CENTER_SERVICE_NAME], check=True)
        return mgr, CENTER_SYSTEMD_PATH
    has_supervise = bool(shutil.which("supervise-daemon"))
    if not has_supervise:
        LOG.warning("当前 OpenRC 未检测到 supervise-daemon，无法启用崩溃自动拉起，将退回后台模式")
    content = render_center_openrc_script(
        python_bin, script_path, data_dir, host, port, origin, update_url,
        has_supervise=has_supervise,
    )
    _write_service_file(CENTER_OPENRC_PATH, content, 0o755)
    subprocess.run(["rc-update", "add", CENTER_SERVICE_NAME, "default"], check=True)
    subprocess.run(["rc-service", CENTER_SERVICE_NAME, "restart"], check=True)
    return mgr, CENTER_OPENRC_PATH


def uninstall_center_service():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise ValueError("卸载开机自启服务需要 root 权限")
    mgr = _detect_service_manager()
    if mgr == "systemd":
        subprocess.run(["systemctl", "disable", "--now", CENTER_SERVICE_NAME], check=False)
        with contextlib.suppress(FileNotFoundError):
            CENTER_SYSTEMD_PATH.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=False)
    elif mgr == "openrc":
        subprocess.run(["rc-service", CENTER_SERVICE_NAME, "stop"], check=False)
        subprocess.run(["rc-update", "del", CENTER_SERVICE_NAME, "default"], check=False)
        with contextlib.suppress(FileNotFoundError):
            CENTER_OPENRC_PATH.unlink()
    else:
        raise ValueError("未检测到 systemd 或 OpenRC")
    with contextlib.suppress(FileNotFoundError):
        CENTER_PID_PATH.unlink()
    return mgr


def main(argv=None):
    parser = argparse.ArgumentParser(description="Center Panel 单文件中控（Python 标准库 / SQLite / 内置网页）")
    parser.add_argument("--data-dir", default="/var/lib/singbox-center", help="数据库目录（默认 /var/lib/singbox-center）")
    parser.add_argument("--host", default="127.0.0.1", help="只允许回环地址，供同机 Nginx 代理")
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--origin", default="https://panel.eulmo.com", help="浏览器和 Agent 使用的公开 HTTPS 来源")
    parser.add_argument("--update-url", default=os.environ.get("CENTER_UPDATE_URL") or DEFAULT_UPDATE_URL, help="面板在线更新脚本地址（须为 HTTPS）")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--init-admin", metavar="USER", help="创建管理员后退出")
    group.add_argument("--reset-admin", metavar="USER", help="重置管理员密码并注销会话后退出")
    group.add_argument("--check", action="store_true", help="检查数据库与管理员；无管理员退出码 3")
    group.add_argument("--install-service", action="store_true", help="自动配置 Systemd / OpenRC 开机自启与崩溃自动拉起并启动")
    group.add_argument("--uninstall-service", action="store_true", help="停止并移除开机自启服务（保留数据目录）")
    parser.add_argument("--dev", action="store_true", help="仅本机测试：允许 HTTP origin 和非 Secure Cookie")
    parser.add_argument("--version", action="version", version=VERSION)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(raw_argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        if args.uninstall_service:
            mgr = uninstall_center_service()
            print(f"已卸载 {CENTER_SERVICE_NAME} 服务（{mgr}），数据目录已保留。")
            return 0
        if not ipaddress.ip_address(args.host).is_loopback:
            raise ValueError("中控只允许监听回环地址。请由 Nginx 对外提供 HTTPS。")
        if not 1 <= args.port <= 65535:
            raise ValueError("监听端口必须是 1–65535")
        origin = normalize_origin(args.origin, args.dev)
        update_url = normalize_update_url(args.update_url, args.dev)
        if args.install_service:
            if args.dev:
                raise ValueError("不能在 --dev 模式下安装生产开机自启服务")
            store = Store(args.data_dir)
            try:
                if not store.has_admin():
                    raise ValueError("尚未创建管理员。请先执行 --init-admin admin。")
            finally:
                store.close()
            mgr, unit_path = install_center_service(args.data_dir, args.host, args.port, origin, update_url)
            print(f"已配置并启动 {CENTER_SERVICE_NAME} 服务（{mgr}）：{unit_path}")
            return 0
        store = Store(args.data_dir)
        if args.init_admin or args.reset_admin:
            password = os.environ.pop("ADMIN_PASSWORD", None)
            if password is None:
                password = getpass.getpass("管理员密码（至少 12 个字符）: ")
                if password != getpass.getpass("再次输入密码: "):
                    raise ValueError("两次密码不一致")
            store.initialize_admin(args.init_admin or args.reset_admin, password, reset=bool(args.reset_admin))
            del password
            print("管理员已创建。" if args.init_admin else "管理员密码已重置，原会话已注销。")
            return 0
        if args.check:
            with store.connect() as db:
                checks = [r[0] for r in db.execute("PRAGMA quick_check")]
                foreign = db.execute("PRAGMA foreign_key_check").fetchone()
            if checks != ["ok"] or foreign:
                raise ValueError("数据库一致性检查未通过")
            if not store.has_admin():
                print("数据库结构正常，但尚未创建管理员。", flush=True)
                return 3
            print("数据库检查通过，管理员已配置。")
            return 0
        if not store.has_admin():
            raise ValueError("尚未创建管理员。请先执行 --init-admin admin；不会开放匿名初始化页面。")
        server = CenterServer((args.host, args.port), store, origin, args.dev, update_url=update_url)
        def stop_server(signum, frame):
            server.restart_requested = False
            def _stop():
                server.begin_shutdown()
                server.shutdown()
            threading.Thread(target=_stop, daemon=True).start()
        signal.signal(signal.SIGTERM, stop_server)
        signal.signal(signal.SIGINT, stop_server)
        LOG.info("Center Panel %s 已启动：HTTP %s:%s；公开地址 %s", VERSION, args.host, args.port, origin)
        if args.dev:
            LOG.warning("本机开发模式已启用，仅用于本机验证")
        try:
            server.serve_forever(poll_interval=0.5)
        finally:
            server.begin_shutdown()
            server.drain(5.0)
            server.server_close()
            store.close()
        if server.restart_requested:
            LOG.info("正在加载新版中控并原地重启…")
            os.execv(sys.executable, [sys.executable, str(Path(__file__).resolve()), *raw_argv])
        return 0
    except (APIError, ValueError, OSError, sqlite3.Error, RuntimeError) as exc:
        LOG.error("%s", str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
