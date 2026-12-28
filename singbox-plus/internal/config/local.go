package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

// Lock acquires the shared sing-box config lock (honoring inherited FD 9 from install-singbox.sh).
func Lock(ctx context.Context) (func(), error) {
	lockPath := paths.ConfigLock()
	if fsutil.InheritedLock(lockPath) {
		return func() {}, nil
	}
	return fsutil.AcquireFileLock(ctx, lockPath, 30*time.Second)
}

// NewManager constructs a config.Manager wired to the local sing-box service and optional sample hook.
func NewManager(statePath string, sampleFn func(context.Context) error, warnFn func(error)) Manager {
	if statePath == "" {
		statePath = paths.StateFile()
	}
	p := Layout(paths.Root(), statePath)
	if _, err := os.Stat(p.Binary); os.IsNotExist(err) && p.Root == "" {
		if bin, e := exec.LookPath("sing-box"); e == nil {
			p.Binary = bin
		}
	}
	svc := LocalService{
		Paths:    p,
		Identify: func() (string, error) { return ProbeCore(p.State, false) },
	}
	return Manager{
		Paths:   p,
		Service: svc,
		Sample:  sampleFn,
		Warn:    warnFn,
	}
}

// ApplyLocal executes local config apply, recover, or restart under the shared config lock.
func ApplyLocal(ctx context.Context, candidate string, force bool, action string, sampleFn func(context.Context) error) error {
	unlock, err := Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	statePath := paths.StateFile()
	m := NewManager(statePath, sampleFn, func(e error) {
		_, _ = fmt.Fprintf(io.Discard, "%v\n", e)
	})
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
	st, err := fsutil.ReadJSONMap(statePath, int64(paths.DefaultMaxBody*4))
	if err != nil && !(errors.Is(err, os.ErrNotExist) && candidate != "") {
		return err
	}
	if candidate != "" {
		next, e := fsutil.ReadJSONMap(candidate, int64(paths.DefaultMaxBody*4))
		if e != nil {
			return e
		}
		if st != nil && st["management"] != nil {
			if !sameCanonicalJSON(st["management"], next["management"]) || !sameCanonicalJSON(st["users"], next["users"]) {
				return fmt.Errorf("托管用户仅可通过中控修改")
			}
		}
		st = next
	}
	if err := schema.ValidateUsers(st["users"], st["management"] != nil); err != nil {
		return err
	}
	return m.Apply(ctx, st, force)
}

func sameCanonicalJSON(a, b any) bool {
	l, e := fsutil.CanonicalJSON(a)
	r, f := fsutil.CanonicalJSON(b)
	return e == nil && f == nil && string(l) == string(r)
}
