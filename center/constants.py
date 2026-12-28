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

VERSION = "2026.12.28.1"
DEFAULT_UPDATE_URL = "https://raw.githubusercontent.com/showcode1024/singbox-auto/main/center-panel.py"
MAX_UPDATE_BYTES = 8 * 1024 * 1024
UPDATE_MARKER = "# SINGBOX_CENTER_STDLIB_V1"
VERSION_RE = re.compile(r'^VERSION\s*=\s*"([^"\r\n]{1,64})"\s*$', re.MULTILINE)
PROTOCOL = 1
MAX_BODY = 2 * 1024 * 1024
MAX_BYTES = (1 << 63) - 1
MAX_PLAUSIBLE_TS = 4_102_444_800
DETAIL_RETENTION_DAYS = 100
MAX_CHART_DAYS = 90
PASSWORD_ITERATIONS = 600_000
SESSION_SECONDS = 8 * 3600
NODE_RE = re.compile(r"n_[0-9a-f]{32}\Z")
USER_RE = re.compile(r"u_[0-9a-f]{32}\Z")
NAME_RE = re.compile(r"[A-Za-z0-9]{1,32}\Z")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
EPOCH_RE = re.compile(r"[A-Za-z0-9_-]{8,128}\Z")
PASS_RE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
SS2022_METHOD = "2022-blake3-aes-128-gcm"
SS2022_PASS_RE = re.compile(r"[A-Za-z0-9+/]{21}[AQgw]==\Z")
SNELL_USERKEY_RE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
SNELL_VERSION = 6
SNELL_MODES = ("default", "unshaped", "unsafe-raw")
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
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admins(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL,created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,username TEXT NOT NULL REFERENCES admins(username),csrf TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(
 id TEXT PRIMARY KEY,name TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'created',
 token_hash TEXT,join_hash TEXT,join_expires INTEGER NOT NULL DEFAULT 0,
 registration_id TEXT UNIQUE,registration_hash TEXT,inventory TEXT NOT NULL DEFAULT '{}',
 hostname TEXT NOT NULL DEFAULT '',revision INTEGER NOT NULL DEFAULT 0,applied_revision INTEGER NOT NULL DEFAULT 0,
 last_seen INTEGER NOT NULL DEFAULT 0,agent_version TEXT NOT NULL DEFAULT '',last_error TEXT NOT NULL DEFAULT '',
 sample_error TEXT NOT NULL DEFAULT '',service_running INTEGER NOT NULL DEFAULT 0,last_sample_at INTEGER NOT NULL DEFAULT 0,
 pending_batches INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL,approved_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS nodes_tokens ON nodes(token_hash) WHERE token_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS nodes_joins ON nodes(join_hash) WHERE join_hash IS NOT NULL;
CREATE TABLE IF NOT EXISTS canceled_registrations(registration_id TEXT PRIMARY KEY,ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS removed_users(user_id TEXT NOT NULL,node_id TEXT NOT NULL,PRIMARY KEY(user_id,node_id));
CREATE INDEX IF NOT EXISTS removed_users_node ON removed_users(node_id);
CREATE TABLE IF NOT EXISTS revoked_bindings(
 node_id TEXT NOT NULL,token_hash TEXT NOT NULL,registration_id TEXT,reason TEXT NOT NULL,
 revoked_at INTEGER NOT NULL,confirmed_at INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(node_id,token_hash));
CREATE TABLE IF NOT EXISTS users(
 id TEXT PRIMARY KEY,name TEXT NOT NULL UNIQUE,uuid TEXT NOT NULL,tuic_pass TEXT NOT NULL,
 ss2022_pass TEXT NOT NULL DEFAULT '',snell_userkey TEXT NOT NULL DEFAULT '',
 enabled INTEGER NOT NULL DEFAULT 1,deleted INTEGER NOT NULL DEFAULT 0,
 origin_node TEXT REFERENCES nodes(id),created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS user_policies(
 user_id TEXT PRIMARY KEY REFERENCES users(id),quota_bytes INTEGER NOT NULL DEFAULT 0,
 quota_period TEXT NOT NULL DEFAULT 'monthly',quota_blocked INTEGER NOT NULL DEFAULT 0,
 subscription_token TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS assignments(
 user_id TEXT NOT NULL REFERENCES users(id),node_id TEXT NOT NULL REFERENCES nodes(id),
 active INTEGER NOT NULL DEFAULT 1,first_seen INTEGER NOT NULL,last_active INTEGER NOT NULL,
 PRIMARY KEY(user_id,node_id));
CREATE INDEX IF NOT EXISTS assignments_nodes ON assignments(node_id,active);
CREATE TABLE IF NOT EXISTS batches(
 node_id TEXT NOT NULL REFERENCES nodes(id),epoch TEXT NOT NULL,seq INTEGER NOT NULL,
 payload_hash TEXT NOT NULL,received_at INTEGER NOT NULL,row_count INTEGER NOT NULL,up INTEGER NOT NULL,down INTEGER NOT NULL,
 PRIMARY KEY(node_id,epoch,seq));
CREATE TABLE IF NOT EXISTS usage(
 node_id TEXT NOT NULL REFERENCES nodes(id),user_id TEXT NOT NULL REFERENCES users(id),ts INTEGER NOT NULL,
 up INTEGER NOT NULL,down INTEGER NOT NULL,PRIMARY KEY(node_id,user_id,ts));
CREATE INDEX IF NOT EXISTS usage_time ON usage(ts);
CREATE INDEX IF NOT EXISTS usage_user_time ON usage(user_id,ts);
CREATE TABLE IF NOT EXISTS totals(
 node_id TEXT NOT NULL REFERENCES nodes(id),user_id TEXT NOT NULL REFERENCES users(id),up INTEGER NOT NULL DEFAULT 0,down INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(node_id,user_id));
CREATE TABLE IF NOT EXISTS activity_events(
 node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,event_id TEXT NOT NULL,
 user_id TEXT REFERENCES users(id) ON DELETE CASCADE,ts INTEGER NOT NULL,kind TEXT NOT NULL,
 source_ip TEXT NOT NULL,target TEXT NOT NULL,port INTEGER NOT NULL,network TEXT NOT NULL,
 inbound TEXT NOT NULL,message TEXT NOT NULL,received_at INTEGER NOT NULL,PRIMARY KEY(node_id,event_id));
CREATE INDEX IF NOT EXISTS activity_events_time ON activity_events(ts);
CREATE INDEX IF NOT EXISTS activity_events_user_time ON activity_events(user_id,ts);
CREATE INDEX IF NOT EXISTS activity_events_node_time ON activity_events(node_id,ts);
CREATE TABLE IF NOT EXISTS activity_receipts(
 node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,event_id TEXT NOT NULL,
 user_id TEXT REFERENCES users(id) ON DELETE CASCADE,ts INTEGER NOT NULL,payload_hash TEXT NOT NULL,
 PRIMARY KEY(node_id,event_id));
CREATE INDEX IF NOT EXISTS activity_receipts_user ON activity_receipts(user_id);
CREATE INDEX IF NOT EXISTS totals_user ON totals(user_id);
CREATE INDEX IF NOT EXISTS activity_receipts_time ON activity_receipts(ts);
CREATE TABLE IF NOT EXISTS activity_hourly(
 node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,user_id TEXT NOT NULL,hour INTEGER NOT NULL,
 connections INTEGER NOT NULL,errors INTEGER NOT NULL,gaps INTEGER NOT NULL,last_at INTEGER NOT NULL,
 PRIMARY KEY(node_id,user_id,hour));
CREATE INDEX IF NOT EXISTS activity_hourly_time ON activity_hourly(hour);
CREATE INDEX IF NOT EXISTS activity_hourly_user_time ON activity_hourly(user_id,hour);
CREATE TABLE IF NOT EXISTS activity_status(
 node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,received_at INTEGER NOT NULL,
 collected_at INTEGER NOT NULL,pending INTEGER NOT NULL,dropped INTEGER NOT NULL,gaps INTEGER NOT NULL,
 error TEXT NOT NULL,source TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL);
"""
