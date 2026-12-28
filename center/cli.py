from .constants import *
from .validators import *
from .store import Store
from .updater import Updater
from .http_server import CenterServer, Handler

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
