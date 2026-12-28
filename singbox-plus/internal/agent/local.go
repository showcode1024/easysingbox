package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/config"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/inventory"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
)

func configLock(ctx context.Context) (func(), error) {
	path := SystemPath("/run/singbox-config.lock")
	if inheritedLock(path) {
		return func() {}, nil
	}
	return AcquireFileLock(ctx, path, 30*time.Second)
}

func (a *Coordinator) manager() config.Manager {
	p := config.Layout(paths.Root(), mapString(a.config, "state_path", DefaultStatePath()))
	service := a.opts.Service
	if service == nil {
		if _, err := os.Stat(p.Binary); os.IsNotExist(err) && p.Root == "" {
			if bin, e := exec.LookPath("sing-box"); e == nil {
				p.Binary = bin
			}
		}
		service = config.LocalService{Paths: p, Identify: func() (string, error) { return a.opts.CoreProbe(a.config, false) }}
	}
	m := config.Manager{Paths: p, Service: service, Warn: func(e error) { Log(a.opts.Stderr, e.Error(), a.config) }}
	m.Sample = func(ctx context.Context) error {
		if a.ledger != nil {
			_, err := a.SampleOnce(ctx, false)
			return err
		}
		// Never fall back to offline Execute("sample-once") while holding configLock,
		// as New() -> recoverLocal() would deadlock or prematurely rollback our journal.
		return SampleIfRunning(ctx, a.configPath)
	}
	return m
}

func (a *Coordinator) recoverLocal() error {
	m := a.manager()
	if !m.Paths.RecoveryPending() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	unlock, err := configLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return m.Recover(ctx)
}
func (a *Coordinator) checkIdentity() error {
	current, err := ReadJSONMap(a.configPath)
	if err != nil {
		return err
	}
	for _, k := range []string{"node_id", "node_token", "registration_id", "db_path"} {
		if current[k] != a.config[k] {
			return agentErr("本机绑定已更改，拒绝应用旧请求")
		}
	}
	return nil
}

func (a *Coordinator) detachState(ctx context.Context) error {
	unlock, err := configLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	m := a.manager()
	if err := m.Recover(ctx); err != nil {
		return err
	}
	if err := a.checkIdentity(); err != nil {
		return err
	}
	st, err := a.readState()
	if err != nil {
		return err
	}
	mg, _ := st["management"].(map[string]any)
	if mg == nil {
		return nil
	}
	if mg["node_id"] != a.config["node_id"] {
		return errors.New("本机配置属于其他绑定")
	}
	if mg["applying_revision"] != nil {
		return errors.New("上次应用尚未确认，请先恢复旧配置")
	}
	st["users"] = inventory.Enabled(st)
	delete(st, "management")
	// Detaching removes disabled records only. It must not start a stopped service.
	return m.Detach(ctx, st)
}

func ApplyLocal(ctx context.Context, candidate string, force bool, action string) error {
	unlock, err := configLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	a := &Coordinator{configPath: DefaultConfigPath(), config: map[string]any{"state_path": DefaultStatePath()}, opts: Options{}.withDefaults()}
	m := a.manager()
	pending := m.Paths.RecoveryPending()
	if err = m.Recover(ctx); err != nil || action == "recover" {
		return err
	}
	if action == "restart" {
		return m.RestartExisting(ctx)
	}
	if pending && candidate != "" {
		return errors.New("已恢复上次操作，请重新选择修改")
	}
	st, err := a.readState()
	if err != nil && !(os.IsNotExist(err) && candidate != "") {
		return err
	}
	if candidate != "" {
		next, e := ReadJSONMap(candidate)
		if e != nil {
			return e
		}
		if st["management"] != nil {
			if !sameJSON(st["management"], next["management"]) || !sameJSON(st["users"], next["users"]) {
				return fmt.Errorf("托管用户仅可通过中控修改")
			}
		}
		st = next
	}
	_, err = ValidatedUsers(st["users"], st["management"] != nil)
	if err != nil {
		return err
	}
	return m.Apply(ctx, st, force)
}
func sameJSON(a, b any) bool {
	l, e := store.CanonicalJSON(a)
	r, f := store.CanonicalJSON(b)
	return e == nil && f == nil && string(l) == string(r)
}
