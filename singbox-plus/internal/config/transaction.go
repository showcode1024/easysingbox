package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Service interface {
	Probe() (string, error)
	Check(context.Context, string) error
	Restart(context.Context) error
	Stop(context.Context) error
}

type Manager struct {
	Paths   Paths
	Service Service
	Sample  func(context.Context) error
	Warn    func(error)
}
type receipt struct{ Digest, Epoch string }
type recovery struct {
	Running  bool
	Existing []bool
}

func (p Paths) receipt() string { return p.Core + ".confirmed" }
func (p Paths) journal() string { return p.Core + ".recovery" }
func (p Paths) targets() []string {
	return []string{p.Cert, p.Key, p.SNI, p.Core, p.State, p.Info, p.YAML, p.receipt()}
}
func (p Paths) put(path string, b []byte) error {
	mode, gid := os.FileMode(0600), -1
	if path == p.Core || path == p.Cert || path == p.Key {
		var err error
		gid, err = groupID(p)
		if err != nil {
			return err
		}
		mode = 0640
		if path == p.Cert {
			mode = 0644
		}
		if path != p.Core {
			dir := filepath.Dir(path)
			if err := os.MkdirAll(dir, 0750); err != nil {
				return err
			}
			if gid >= 0 {
				if err := os.Chown(dir, 0, gid); err != nil {
					return err
				}
			}
			if err := os.Chmod(dir, 0750); err != nil {
				return err
			}
		}
	}
	return Atomic(path, b, mode, gid)
}

func (m Manager) backup(running bool) error {
	p := m.Paths
	dir, err := os.MkdirTemp(filepath.Dir(p.Core), ".recovery-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	r := recovery{Running: running}
	for i, path := range p.targets() {
		old, err := optional(path)
		if err != nil {
			return err
		}
		r.Existing = append(r.Existing, old != nil)
		if old != nil {
			if err = Atomic(filepath.Join(dir, fmt.Sprint(i)), old, 0600, -1); err != nil {
				return err
			}
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err = Atomic(filepath.Join(dir, "manifest"), data, 0600, -1); err != nil {
		return err
	}
	if err = os.Rename(dir, p.journal()); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p.Core))
}
func (p Paths) complete() error {
	done := p.journal() + ".done"
	if err := os.Rename(p.journal(), done); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(p.Core)); err != nil {
		return err
	}
	return os.RemoveAll(done)
}

// Recover is idempotent. A failed restore retains the entire recovery point,
// even if a previous attempt already restored some of its files.
func (m Manager) Recover(ctx context.Context) error {
	p := m.Paths
	if _, err := os.Stat(p.journal()); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(p.journal(), "manifest"))
	if err != nil {
		return err
	}
	var r recovery
	if json.Unmarshal(data, &r) != nil || len(r.Existing) != len(p.targets()) {
		return fmt.Errorf("恢复点损坏，请检查 %s", p.journal())
	}
	for i, path := range p.targets() {
		if !r.Existing[i] {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		data, err := os.ReadFile(filepath.Join(p.journal(), fmt.Sprint(i)))
		if err != nil {
			return err
		}
		cur, err := optional(path)
		if err != nil {
			return err
		}
		if cur != nil && bytes.Equal(data, cur) {
			continue
		}
		if err = p.put(path, data); err != nil {
			return err
		}
	}
	_, started := os.Stat(filepath.Join(p.journal(), "restart"))
	if started == nil {
		if r.Running {
			if _, err = m.restart(ctx); err != nil {
				return err
			}
		} else if err = m.Service.Stop(ctx); err != nil {
			return err
		}
	}
	return p.complete()
}

func (m Manager) restart(ctx context.Context) (string, error) {
	old, _ := m.Service.Probe()
	if err := m.Service.Restart(ctx); err != nil {
		return "", err
	}
	epoch, err := m.Service.Probe()
	if err != nil {
		return "", err
	}
	if epoch == "" || epoch == old {
		return "", fmt.Errorf("核心实例未切换")
	}
	return epoch, nil
}

func digest(p Paths, files map[string][]byte) string {
	h := sha256.New()
	for _, key := range []string{p.Core, p.Cert, p.Key, p.SNI} {
		if data, ok := files[key]; ok {
			fmt.Fprintf(h, "%d:", len(data))
			h.Write(data)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (m Manager) confirmed(files map[string][]byte, d, epoch string) bool {
	p := m.Paths
	raw, err := os.ReadFile(p.receipt())
	var last receipt
	if err != nil || json.Unmarshal(raw, &last) != nil || last.Digest != d || last.Epoch != epoch || epoch == "" {
		return false
	}
	for _, path := range []string{p.Core, p.Cert, p.Key, p.SNI} {
		if candidate, ok := files[path]; ok {
			old, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(old, candidate) {
				return false
			}
		}
	}
	return true
}

func (m Manager) check(ctx context.Context, state object, files map[string][]byte) error {
	p := m.Paths
	dir, err := os.MkdirTemp(filepath.Dir(p.Core), ".check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	candidate := files[p.Core]
	if cert, ok := files[p.Cert]; ok {
		key := files[p.Key]
		p.Cert = filepath.Join(dir, "tuic.crt")
		p.Key = filepath.Join(dir, "tuic.key")
		if err = os.WriteFile(p.Cert, cert, 0600); err != nil {
			return err
		}
		if err = os.WriteFile(p.Key, key, 0600); err != nil {
			return err
		}
		candidate, err = Render(state, p)
		if err != nil {
			return err
		}
	}
	path := filepath.Join(dir, "config.json")
	if err = os.WriteFile(path, candidate, 0600); err != nil {
		return err
	}
	return m.Service.Check(ctx, path)
}

func (m Manager) sample(ctx context.Context) {
	if m.Sample == nil {
		return
	}
	limited, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := m.Sample(limited); err != nil && m.Warn != nil {
		m.Warn(fmt.Errorf("停服前采样失败，可能有统计缺口: %w", err))
	}
}

// Apply runs under the shared config lock. State and exports are committed
// only after the new core is verified. No center request runs under this lock.
func (m Manager) Apply(ctx context.Context, state object, force bool) (err error) {
	p := m.Paths
	files, err := credentials(state, p)
	if err != nil {
		return err
	}
	if files[p.Core], err = Render(state, p); err != nil {
		return err
	}
	if files[p.State], err = json.MarshalIndent(state, "", "  "); err != nil {
		return err
	}
	if files[p.Info], files[p.YAML], err = Export(state, p, ""); err != nil {
		return err
	}
	if err = m.check(ctx, state, files); err != nil {
		return err
	}
	epoch, probeErr := m.Service.Probe()
	d := digest(p, files)
	restart := force || probeErr != nil || !m.confirmed(files, d, epoch)
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = m.backup(probeErr == nil); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			recoveryCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if e := m.Recover(recoveryCtx); e != nil {
				err = fmt.Errorf("%w；回滚失败，请保留 %s: %v", err, p.journal(), e)
			}
		}
	}()
	if restart {
		if probeErr == nil {
			m.sample(ctx)
		}
		for _, path := range []string{p.Cert, p.Key, p.SNI, p.Core} {
			if b, ok := files[path]; ok {
				if err = p.put(path, b); err != nil {
					return err
				}
			}
		}
		if err = Atomic(filepath.Join(p.journal(), "restart"), []byte("1"), 0600, -1); err != nil {
			return err
		}
		if epoch, err = m.restart(ctx); err != nil {
			return err
		}
	}
	observed, e := m.Service.Probe()
	if e != nil || observed != epoch {
		return fmt.Errorf("提交前运行实例发生变化")
	}
	rawReceipt, err := json.Marshal(receipt{d, epoch})
	if err != nil {
		return err
	}
	files[p.receipt()] = rawReceipt
	for _, path := range []string{p.State, p.Info, p.YAML, p.receipt()} {
		if err = p.put(path, files[path]); err != nil {
			return err
		}
	}
	return p.complete()
}
func (p Paths) RecoveryPending() bool {
	_, err := os.Stat(p.journal())
	return !errors.Is(err, os.ErrNotExist)
}

func (m Manager) Detach(ctx context.Context, state object) (err error) {
	p := m.Paths
	info, yaml, err := Export(state, p, "")
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	_, running := m.Service.Probe()
	if err = m.backup(running == nil); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			recoveryCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			err = errors.Join(err, m.Recover(recoveryCtx))
		}
	}()
	if err = p.put(p.Info, info); err != nil {
		return err
	}
	if err = p.put(p.YAML, yaml); err != nil {
		return err
	}
	if err = p.put(p.State, data); err != nil {
		return err
	}
	return p.complete()
}

// RestartExisting preserves the explicit direct-restart menu action. Never
// issue a receipt for a runtime configuration that wasn't rendered here.
func (m Manager) RestartExisting(ctx context.Context) error {
	if err := m.Service.Check(ctx, m.Paths.Core); err != nil {
		return err
	}
	m.sample(ctx)
	_, err := m.restart(ctx)
	return err
}
