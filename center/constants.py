# --- stdlib imports ---
#!/usr/bin/env python3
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
