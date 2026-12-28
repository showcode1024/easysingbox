package agent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type Command struct {
	Action          string
	Force           bool
	URL, Code, Name string
	Choices         map[string]string
	Rebind          bool
}
type response struct {
	Value map[string]any
	Error string
}
type commandRequest struct {
	Command
	result chan response
}

func socketPath(path string) string {
	if path == DefaultConfigPath() && os.Getenv("TEST_ROOT") == "" {
		return SystemPath("/run/singbox-agent.sock")
	}
	return filepath.Join(os.TempDir(), "singbox-"+hashText(path)[:20]+".sock")
}
func statusPath(path string) string {
	if path == DefaultConfigPath() {
		return SystemPath("/var/lib/singbox-agent/status.json")
	}
	return path + ".status.json"
}
func socketCall(ctx context.Context, path string, cmd Command) (map[string]any, bool, error) {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socketPath(path))
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(150 * time.Second)
	}
	conn.SetDeadline(deadline)
	if err = json.NewEncoder(conn).Encode(cmd); err != nil {
		return nil, true, err
	}
	dec := json.NewDecoder(io.LimitReader(conn, store.MaxBody))
	dec.UseNumber()
	var res response
	if err = dec.Decode(&res); err != nil {
		return nil, true, err
	}
	if res.Error != "" {
		return nil, true, errors.New(res.Error)
	}
	return res.Value, true, nil
}

// Snapshot never opens an accounting database. A stale file does not release
// the user-management lock or establish the health of the proxy.
func Snapshot(path string, opts Options) (map[string]any, error) {
	cfg, err := ReadJSONMap(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	state, _ := ReadJSONMap(mapString(cfg, "state_path", DefaultStatePath()))
	mg, _ := state["management"].(map[string]any)
	mode := "standalone"
	if cfg["node_token"] != nil {
		mode = "registering"
	}
	if mg["mode"] == "managed" || mg["mode"] == "pending" || cfg["status"] == "active" {
		mode = "managed"
	}
	st, e := ReadJSONMap(statusPath(path))
	if e != nil || st["node_id"] != cfg["node_id"] || st["binding"] != bindingTag(cfg) {
		st = map[string]any{}
	}
	ts, _ := parseInt64Exact(st["updated_at"])
	age := time.Now().Unix() - ts
	stale := age > 45 || age < 0
	if st["management"] == "managed" && cfg["node_token"] != nil {
		mode = "managed"
	}
	if cfg["node_token"] == nil && mg["mode"] == nil {
		mode = "standalone"
	}
	st["configured"] = cfg != nil
	st["version"] = opts.Version
	st["stale"] = stale
	st["node_id"] = cfg["node_id"]
	st["center_url"] = cfg["center_url"]
	st["management"] = mode
	st["status"] = mode
	st["editable"] = mode == "standalone" || mode == "registering" && mg["mode"] == nil
	st["history"] = cfg["rebind_key"] != nil
	if stale {
		st["health"] = "unknown"
	}
	_, err = opts.withDefaults().CoreProbe(cfg, false)
	st["service_running"] = err == nil
	conn, e := net.DialTimeout("unix", socketPath(path), 300*time.Millisecond)
	st["socket"] = e == nil
	if e == nil {
		conn.Close()
	}
	return st, nil
}

func bindingTag(cfg map[string]any) string {
	return hashText(mapString(cfg, "registration_id", ""))[:16]
}

func serviceActive(ctx context.Context, path string) bool {
	if os.Getenv("TEST_ROOT") != "" || path != DefaultConfigPath() {
		return false
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "singbox-agent").Run() == nil
	}
	if _, err := os.Stat("/run/openrc"); err == nil {
		return exec.CommandContext(ctx, "rc-service", "singbox-agent", "status").Run() == nil
	}
	return false
}

// SampleIfRunning asks an already-running daemon to sample over its Unix socket.
// It never opens the ledger offline or triggers recovery, making it safe to call
// from ApplyLocal while configLock is already held.
func SampleIfRunning(ctx context.Context, path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	_, connected, err := socketCall(ctx, path, Command{Action: "sample-once"})
	if !connected {
		return nil
	}
	return err
}

// Execute is the only CLI entry. A connected socket failure can mean the
// operation already ran, so it must never trigger a second, offline execution.
func Execute(ctx context.Context, path string, cmd Command, opts Options) (map[string]any, error) {
	if cmd.Action == "status" {
		return Snapshot(path, opts)
	}
	if cmd.Action != "run" {
		if result, connected, err := socketCall(ctx, path, cmd); connected {
			return result, err
		}
		if serviceActive(ctx, path) {
			return nil, agentErr("Agent 正在运行但控制接口不可用，请稍后重试")
		}
	}
	unlock, err := AcquireFileLock(ctx, path+".owner.lock", 100*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer unlock()
	cfg, err := ReadJSONMap(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	lock := mapString(cfg, "db_path", DefaultDBPath()) + ".run.lock"
	release, err := AcquireFileLock(ctx, lock, 100*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer release()
	if cmd.Action == "join" {
		opts.Choices = cmd.Choices
		opts.Rebind = cmd.Rebind
		result, e := Join(ctx, path, cmd.URL, cmd.Code, cmd.Name, opts)
		if c, err := New(path, opts); err == nil {
			c.writeStatus()
		}
		return result, e
	}
	c, err := New(path, opts)
	if err != nil {
		return nil, err
	}
	if cmd.Action == "run" {
		return nil, c.serve(ctx)
	}
	defer c.writeStatus()
	return c.perform(ctx, cmd)
}

func (a *Coordinator) perform(ctx context.Context, cmd Command) (map[string]any, error) {
	switch cmd.Action {
	case "sample-once":
		return a.SampleOnce(ctx, false)
	case "sync-once", "reconnect":
		result, err := a.SyncOnce(ctx, true, true)
		if err == nil && result["applied"] == true {
			return a.SyncOnce(ctx, true, false)
		}
		return result, err
	case "detach":
		return a.Detach(ctx, cmd.Force)
	case "cancel":
		return a.Cancel(ctx)
	case "diagnose":
		return a.diagnose(ctx)
	case "change-url":
		return a.changeAddress(ctx, cmd)
	default:
		return nil, agentErr("当前操作需要先停止 Agent 或检查接入状态")
	}
}

func (a *Coordinator) serveConn(ctx context.Context, conn net.Conn, commands chan<- commandRequest) {
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var cmd Command
	if json.NewDecoder(io.LimitReader(conn, 32768)).Decode(&cmd) != nil {
		return
	}
	req := commandRequest{cmd, make(chan response, 1)}
	if cmd.Action == "sample-once" {
		worker, err := a.worker()
		var result map[string]any
		redactCfg := a.config
		if err == nil {
			redactCfg = worker.config
			sampleCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			result, err = worker.SampleOnce(sampleCtx, false)
		}
		req.result <- reply(result, err, redactCfg)
	} else {
		select {
		case commands <- req:
		case <-ctx.Done():
			return
		}
	}
	select {
	case r := <-req.result:
		conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_ = json.NewEncoder(conn).Encode(r)
	case <-ctx.Done():
		select {
		case r := <-req.result:
			conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_ = json.NewEncoder(conn).Encode(r)
		default:
		}
	}
}
func reply(value map[string]any, err error, cfg map[string]any) response {
	r := response{Value: value}
	if err != nil {
		r.Error = Redact(err.Error(), cfg)
	}
	return r
}
