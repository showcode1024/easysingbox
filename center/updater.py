from .constants import *
from .validators import *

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
            with store.transaction(notify=False) as db:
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
