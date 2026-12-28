package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/center"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = center.Version

const (
	serviceName = "singbox-center"
	systemdPath = "/etc/systemd/system/singbox-center.service"
	openrcPath  = "/etc/init.d/singbox-center"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("center-panel", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dataDir := fs.String("data-dir", "/var/lib/singbox-center", "SQLite data directory")
	host := fs.String("host", "127.0.0.1", "loopback listen address")
	port := fs.Int("port", 8099, "listen port")
	origin := fs.String("origin", "", "public HTTPS origin URL (required for serving or --install-service)")
	updateRepo := fs.String("update-repo", center.DefaultUpdateRepo, "GitHub repo (owner/name) for release updates")
	initAdmin := fs.String("init-admin", "", "create admin user and exit")
	resetAdmin := fs.String("reset-admin", "", "reset admin password and exit")
	checkOnly := fs.Bool("check", false, "verify database integrity and admin presence (exit 3 if no admin)")
	installSvc := fs.Bool("install-service", false, "install systemd/OpenRC service and start")
	uninstallSvc := fs.Bool("uninstall-service", false, "stop and remove systemd/OpenRC service")
	dev := fs.Bool("dev", false, "local development mode (allows loopback HTTP origin)")
	showVer := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVer {
		fmt.Printf("center-panel %s\n", Version)
		return 0
	}
	if *uninstallSvc {
		if err := uninstallService(); err != nil {
			log.Println(err)
			return 1
		}
		fmt.Printf("已卸载 %s 服务，数据目录已保留。\n", serviceName)
		return 0
	}
	addr, err := netip.ParseAddr(*host)
	if err != nil || !addr.IsLoopback() {
		log.Println("中控只允许监听回环地址。请由 Nginx 对外提供 HTTPS。")
		return 1
	}
	if *port < 1 || *port > 65535 {
		log.Println("监听端口必须是 1–65535")
		return 1
	}
	needsOrigin := *initAdmin == "" && *resetAdmin == "" && !*checkOnly
	var cleanOrigin string
	if needsOrigin || strings.TrimSpace(*origin) != "" {
		if strings.TrimSpace(*origin) == "" {
			log.Println("请通过 --origin 指定完整 HTTPS 公开域名来源。")
			return 1
		}
		cleanOrigin, err = normalizeOrigin(*origin, *dev)
		if err != nil {
			log.Println(err)
			return 1
		}
	}

	store, err := center.OpenStore(*dataDir)
	if err != nil {
		log.Printf("打开数据库失败: %v", err)
		return 1
	}
	store.Version = Version
	defer store.Close()

	if *initAdmin != "" || *resetAdmin != "" {
		user := *initAdmin
		reset := false
		if *resetAdmin != "" {
			user = *resetAdmin
			reset = true
		}
		pw, err := readPassword()
		if err != nil {
			log.Println(err)
			return 1
		}
		if err := store.InitializeAdmin(user, pw, reset); err != nil {
			log.Println(err)
			return 1
		}
		if reset {
			fmt.Println("管理员密码已重置，原会话已注销。")
		} else {
			fmt.Println("管理员已创建。")
		}
		return 0
	}
	if *checkOnly {
		hasAdmin, err := store.Check()
		if err != nil {
			log.Printf("数据库检查失败: %v", err)
			return 1
		}
		if !hasAdmin {
			fmt.Println("数据库结构正常，但尚未创建管理员。")
			return 3
		}
		fmt.Println("数据库检查通过，管理员已配置。")
		return 0
	}
	if *installSvc {
		if *dev {
			log.Println("不能在 --dev 模式下安装生产服务")
			return 1
		}
		if !store.HasAdmin() {
			log.Println("尚未创建管理员，请先执行 --init-admin admin")
			return 1
		}
		if err := installService(*dataDir, *host, *port, cleanOrigin, *updateRepo); err != nil {
			log.Println(err)
			return 1
		}
		fmt.Printf("已配置并启动 %s 服务。\n", serviceName)
		return 0
	}
	if !store.HasAdmin() {
		log.Println("尚未创建管理员。请先执行 --init-admin admin。")
		return 1
	}

	srvHandler, err := center.NewServer(store, cleanOrigin, *dev, *updateRepo)
	if err != nil {
		log.Println(err)
		return 1
	}
	listenAddr := net.JoinHostPort(*host, fmt.Sprintf("%d", *port))
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var restartRequested atomic.Bool
	srvHandler.OnRestartRequest = func() {
		restartRequested.Store(true)
		stop()
	}

	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				store.Maintain(false)
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("Center Panel %s 已启动：HTTP %s；公开地址 %s", Version, listenAddr, cleanOrigin)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Println(err)
			return 1
		}
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		if restartRequested.Load() {
			if os.Getenv("INVOCATION_ID") == "" && os.Getenv("RC_SVCNAME") == "" {
				_ = store.Close()
				if err := reexecSelf(); err != nil {
					log.Printf("自重启失败，请手动拉起新进程: %v", err)
					return 1
				}
			}
			log.Println("更新已写入，退出进程等待托管服务重启。")
		}
	}
	return 0
}

func normalizeOrigin(raw string, dev bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("--origin 必须是完整域名来源，不能包含路径或参数")
	}
	host := strings.ToLower(u.Hostname())
	isLoop := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if u.Scheme != "https" && !(dev && u.Scheme == "http" && isLoop) {
		return "", errors.New("生产环境 --origin 必须使用 HTTPS")
	}
	if dev && !isLoop {
		return "", errors.New("--dev 只能配合本机 origin")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host, "/"), nil
}

func readPassword() (string, error) {
	if pw, ok := os.LookupEnv("ADMIN_PASSWORD"); ok {
		_ = os.Unsetenv("ADMIN_PASSWORD")
		return pw, nil
	}
	fmt.Fprint(os.Stderr, "管理员密码（至少 12 个字符）: ")
	b1, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "再次输入密码: ")
	b2, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(b1) != string(b2) {
		return "", errors.New("两次密码不一致")
	}
	return string(b1), nil
}

func hasControlChar(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func systemdQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, `%`, `%%`)
	s = strings.ReplaceAll(s, `$`, `$$`)
	return `"` + s + `"`
}

func shDoubleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, `$`, `\$`)
	s = strings.ReplaceAll(s, "`", "\\`")
	return `"` + s + `"`
}

func shSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func systemdUsesUnitStartLimit() bool {
	out, err := exec.Command("systemctl", "--version").Output()
	if err != nil {
		return true
	}
	line := strings.SplitN(string(out), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		if ver, err := strconv.Atoi(fields[1]); err == nil && ver < 230 {
			return false
		}
	}
	return true
}

func installService(dataDir, host string, port int, origin, repo string) error {
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		return errors.New("请使用 root 权限安装服务")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	for _, val := range []string{exe, absData, host, origin, repo} {
		if hasControlChar(val) {
			return errors.New("服务参数包含非法控制字符")
		}
	}
	portStr := strconv.Itoa(port)
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		execStart := strings.Join([]string{
			systemdQuote(exe),
			"--data-dir", systemdQuote(absData),
			"--host", systemdQuote(host),
			"--port", portStr,
			"--origin", systemdQuote(origin),
			"--update-repo", systemdQuote(repo),
		}, " ")
		unitLimit, svcLimit := "StartLimitIntervalSec=0\n", ""
		if !systemdUsesUnitStartLimit() {
			unitLimit, svcLimit = "", "StartLimitInterval=0\n"
		}
		unit := fmt.Sprintf("[Unit]\nDescription=sing-box center panel\nAfter=network-online.target\nWants=network-online.target\n%s\n[Service]\nType=simple\nUMask=0077\nExecStart=%s\nRestart=always\nRestartSec=5s\n%sTimeoutStopSec=15s\nNoNewPrivileges=true\n\n[Install]\nWantedBy=multi-user.target\n", unitLimit, execStart, svcLimit)
		if err := fsutil.AtomicWrite(systemdPath, []byte(unit), 0o644, -1); err != nil {
			return err
		}
		if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
			return err
		}
		return exec.Command("systemctl", "enable", "--now", serviceName).Run()
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		cmdArgs := strings.Join([]string{
			"--data-dir", shSingleQuote(absData),
			"--host", shSingleQuote(host),
			"--port", portStr,
			"--origin", shSingleQuote(origin),
			"--update-repo", shSingleQuote(repo),
		}, " ")
		script := fmt.Sprintf("#!/sbin/openrc-run\ndescription=\"sing-box center panel\"\nsupervisor=\"supervise-daemon\"\nrespawn_delay=5\nrespawn_max=0\ncommand=%s\ncommand_args=%s\npidfile=\"/run/%s.pid\"\numask=\"0077\"\ndepend() { need net; after firewall; }\n", shDoubleQuote(exe), shDoubleQuote(cmdArgs), serviceName)
		if err := fsutil.AtomicWrite(openrcPath, []byte(script), 0o755, -1); err != nil {
			return err
		}
		_ = exec.Command("rc-update", "add", serviceName, "default").Run()
		return exec.Command("rc-service", serviceName, "restart").Run()
	}
	return errors.New("未检测到 systemd 或 OpenRC")
}

func uninstallService() error {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		_ = exec.Command("systemctl", "disable", "--now", serviceName).Run()
		_ = os.Remove(systemdPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		return nil
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		_ = exec.Command("rc-service", serviceName, "stop").Run()
		_ = exec.Command("rc-update", "del", serviceName, "default").Run()
		_ = os.Remove(openrcPath)
		return nil
	}
	return errors.New("未检测到 systemd 或 OpenRC")
}
