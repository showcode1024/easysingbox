from .constants import *
from .validators import *
from .updater import *
from .assets import *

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
        self.wait_slots = threading.BoundedSemaphore(256)
        self.wait_lock = threading.Lock()
        self.wait_per_node = {}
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

    def acquire_wait_slot(self, node_id):
        with self.wait_lock:
            current = self.wait_per_node.get(node_id, 0)
            if current >= 2:
                return False
            if not self.wait_slots.acquire(blocking=False):
                return False
            self.wait_per_node[node_id] = current + 1
            return True

    def release_wait_slot(self, node_id):
        with self.wait_lock:
            current = self.wait_per_node.get(node_id, 0)
            if current <= 1:
                self.wait_per_node.pop(node_id, None)
            else:
                self.wait_per_node[node_id] = current - 1
            self.wait_slots.release()

    def begin_shutdown(self):
        self.stop_event.set()
        self.store._notify_changes()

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
                    with store.transaction(notify=False) as db:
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
            if method == "POST" and path in ("/api/agent/preflight", "/api/agent/registration", "/api/agent/register"):
                ip = self.client_ip()
                self.server.public_limiter.check("agent_enroll|" + ip, ip)
            if method == "POST" and path == "/api/agent/preflight":
                return self.respond(200, store.preflight(data, self.server.origin))
            if method == "POST" and path == "/api/agent/registration":
                return self.respond(200, store.registration_result(data))
            if method == "POST" and path == "/api/agent/revoked":
                return self.respond(200, store.confirm_revocation(data, self.token()))
            if method == "POST" and path == "/api/agent/register":
                return self.respond(200, store.register(data))
            if method == "POST" and path == "/api/agent/sync":
                return self.respond(200, store.sync(data, self.token()))
            if method == "POST" and path == "/api/agent/activity":
                return self.respond(200, store.ingest_activity(data, self.token()))
            if method == "POST" and path == "/api/agent/wait":
                token = self.token()
                node_id = data.get("node_id")
                # Authenticate before dedicating a long-lived notification slot.
                with store.connect() as db:
                    store._authenticated_node(db, node_id, token)
                if not self.server.acquire_wait_slot(node_id):
                    raise APIError(429, "变更通知连接已满，请稍后重试")
                self.server.release_worker_slot()
                try:
                    return self.respond(200, store.wait_for_changes(data, token, stop_event=self.server.stop_event))
                finally:
                    self.server.release_wait_slot(node_id)
            if method == "POST" and path == "/api/agent/detach":
                return self.respond(200, store.detach(data, self.token()))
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
            match = re.fullmatch(r"/api/admin/nodes/(n_[0-9a-f]{32})/(approve|revoke|restore|resolve|join-code)", path)
            if match and method == "POST":
                function = {"approve": store.approve_node, "revoke": store.revoke_node, "restore": store.restore_node, "resolve": store.resolve_conflict, "join-code": store.reissue_join}[match[2]]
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
            if exc.status == 410:
                value.update(protocol=PROTOCOL, detached=True)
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
