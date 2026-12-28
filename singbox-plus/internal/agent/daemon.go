package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/activity"
)

func (a *Coordinator) worker() (*Coordinator, error) {
	cfg, err := ReadJSONMap(a.configPath)
	if err != nil {
		return nil, err
	}
	if cfg["db_path"] != a.ledger.LogicalPath() {
		return nil, agentErr("账本路径已变化，请重新启动 Agent")
	}
	return &Coordinator{config: cfg, configPath: a.configPath, ledger: a.ledger, opts: a.opts}, nil
}

func (a *Coordinator) status() (map[string]any, error) {
	s, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	blocked, err := a.ledger.MetaBool("auth_error", false)
	if err != nil {
		return nil, err
	}
	health, state := "unknown", "synced"
	switch {
	case blocked:
		health = "auth_error"
	case s.SyncError != "":
		health = "offline"
	case s.LastSyncAt != nil && time.Now().Unix()-*s.LastSyncAt <= 60:
		health = "online"
	}
	switch {
	case s.Conflict != "":
		state = "conflict"
		if !blocked {
			health = "online"
		}
	case s.ApplyError != "":
		state = "failed"
	case s.Pending != nil || s.Management == "registering" || s.AppliedRevision != s.TargetRevision:
		state = "pending"
	}
	st := map[string]any{"node_id": a.config["node_id"], "binding": bindingTag(a.config), "center_url": a.config["center_url"],
		"version": a.opts.Version, "updated_at": time.Now().Unix(), "service_running": a.isRunning(),
		"management": s.Management, "health": health, "sync": state, "conflict": s.Conflict,
		"applied_revision": s.AppliedRevision, "target_revision": s.TargetRevision,
		"last_sync_at": s.LastSyncAt, "last_sample_at": s.LastSampleAt, "error_at": s.ErrorAt,
		"pending_batches": s.PendingBatches, "pending_bytes": s.PendingBytes, "unpackaged_rows": s.UnpackagedRows,
		"rejected": s.Rejected, "batch_error": s.BatchError}
	if s.Pending != nil {
		st["operation"] = s.Pending.Kind
		st["stage"] = s.Pending.Stage
	}
	for k, v := range map[string]string{"sync_error": s.SyncError, "apply_error": s.ApplyError, "collector_error": s.CollectorError} {
		if v != "" {
			st[k] = Redact(v, a.config)
		}
	}
	var act map[string]any
	if a.ledger.ReadMeta("activity", &act) == nil {
		st["activity"] = act
	}
	return st, nil
}

func (a *Coordinator) writeStatus() {
	if a.statusMu != nil {
		a.statusMu.Lock()
		defer a.statusMu.Unlock()
	}
	st, err := a.status()
	if err == nil {
		err = AtomicJSON(statusPath(a.configPath), st)
	}
	if err != nil {
		Log(a.opts.Stderr, err.Error(), a.config)
	}
}

func (a *Coordinator) Run(ctx context.Context) error {
	release, err := AcquireFileLock(ctx, a.ledger.LogicalPath()+".run.lock", 100*time.Millisecond)
	if err != nil {
		return err
	}
	defer release()
	return a.serve(ctx)
}

type notice struct {
	binding, origin string
	err             error
}

func (a *Coordinator) serve(parent context.Context) error {
	s, err := a.ledger.Summary()
	if err != nil {
		return err
	}
	if s.Management == "standalone" {
		return nil
	}
	release, err := a.ledger.Hold()
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	path := socketPath(a.configPath)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return agentErr("控制接口路径已被其他文件占用")
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		return err
	}
	commands := make(chan commandRequest)
	changes := make(chan notice, 4)
	var wg sync.WaitGroup
	spawn := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	defer func() {
		cancel()
		ln.Close()
		wg.Wait()
		a.writeStatus()
		if a.transport != nil {
			a.transport.Close()
		}
	}()
	// Don't advertise an old online result on startup.
	a.writeStatus()
	spawn(func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			spawn(func() { a.serveConn(ctx, conn, commands) })
		}
	})
	spawn(func() {
		for ctx.Err() == nil {
			if w, e := a.worker(); e == nil {
				w.writeStatus()
			}
			if !sleepCtx(ctx, 10*time.Second) {
				return
			}
		}
	})
	spawn(func() {
		for ctx.Err() == nil {
			if w, e := a.worker(); e == nil {
				_, _ = w.SampleOnce(ctx, false)
			}
			if !sleepCtx(ctx, a.opts.SampleInterval) {
				return
			}
		}
	})
	spawn(func() { a.listenChanges(ctx, changes) })
	spawn(func() { a.collectActivity(ctx, changes) })
	timer := time.NewTimer(0)
	defer timer.Stop()
	delay := a.opts.SyncInterval
	for ctx.Err() == nil {
		var result map[string]any
		var e error
		select {
		case <-ctx.Done():
			return nil
		case cmd := <-commands:
			result, e = a.perform(ctx, cmd.Command)
			cmd.result <- reply(result, e, a.config)
		case n := <-changes:
			if n.binding != bindingTag(a.config) || n.origin != a.config["center_url"] {
				continue
			}
			if revoked(n.err, a.config) {
				result, e = a.finishDetach(ctx, true)
			} else if authFailure(n.err) {
				e = n.err
				_ = a.ledger.SetMeta(map[string]any{"auth_error": true, "sync_error": Redact(e.Error(), a.config), "error_at": time.Now().Unix()})
			} else {
				result, e = a.SyncOnce(ctx, false, true)
			}
		case <-timer.C:
			result, e = a.SyncOnce(ctx, false, true)
		}
		if result["status"] == "detached" {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		a.writeStatus()
		if e != nil {
			Log(a.opts.Stderr, e.Error(), a.config)
			timer.Reset(delay)
			delay = min(delay*2, 120*time.Second)
		} else {
			delay = a.opts.SyncInterval
			if result["applied"] == true {
				timer.Reset(100 * time.Millisecond)
			} else {
				timer.Reset(delay)
			}
		}
	}
	return nil
}

func (a *Coordinator) listenChanges(ctx context.Context, ch chan<- notice) {
	var w *Coordinator
	closeWorker := func() {
		if w != nil && w.transport != nil {
			w.transport.Close()
			w.transport = nil
		}
	}
	defer closeWorker()
	for ctx.Err() == nil {
		fresh, err := a.worker()
		if err != nil {
			sleepCtx(ctx, 3*time.Second)
			continue
		}
		if w == nil || fresh.config["center_url"] != w.config["center_url"] || fresh.config["node_id"] != w.config["node_id"] {
			closeWorker()
			w = fresh
		}
		s, e := a.ledger.Summary()
		blocked, _ := a.ledger.MetaBool("auth_error", false)
		if e != nil || s.Management == "standalone" || s.Conflict != "" || blocked || w.config["node_id"] == nil {
			sleepCtx(ctx, time.Second)
			continue
		}
		res, err := w.WaitChanges(ctx, false)
		if ctx.Err() != nil {
			return
		}
		if res["detach_requested"] == true || res["changed"] == true || authFailure(err) {
			select {
			case ch <- notice{bindingTag(w.config), mapString(w.config, "center_url", ""), err}:
			case <-ctx.Done():
				return
			}
		}
		var te *TransportError
		if errors.As(err, &te) && te.Status == 404 && te.Code == "" {
			// Reverse proxies can return transient 404 during reload; back off instead of exiting forever.
			sleepCtx(ctx, 15*time.Second)
			continue
		}
		if err != nil || res["changed"] == true || res["stale_revision"] == true || res["skipped"] == true {
			sleepCtx(ctx, 3*time.Second)
		}
	}
}

func (a *Coordinator) collectActivity(ctx context.Context, ch chan<- notice) {
	var col *activity.Collector
	var uploader *Coordinator
	closeUploader := func() {
		if uploader != nil && uploader.transport != nil {
			uploader.transport.Close()
			uploader.transport = nil
		}
	}
	defer closeUploader()
	var due time.Time
	for ctx.Err() == nil {
		s, err := a.ledger.Summary()
		if err != nil || s.AppliedRevision == 0 || s.Management == "standalone" || s.Pending != nil && s.Pending.Kind == "detach" {
			sleepCtx(ctx, 150*time.Millisecond)
			continue
		}
		w, err := a.worker()
		if err != nil {
			sleepCtx(ctx, time.Second)
			continue
		}
		if col == nil {
			col, err = activity.NewCollector(a.configPath)
			if err != nil {
				_ = a.ledger.SetMeta(map[string]any{"activity": map[string]any{"error": Redact(err.Error(), w.config)}})
				sleepCtx(ctx, 5*time.Second)
				continue
			}
			col.SetAliasSource(a.ledger.Aliases)
		}
		more, _, err := col.CollectOnce()
		if err != nil {
			_ = col.SetError(Redact(err.Error(), w.config))
		}
		blocked, _ := a.ledger.MetaBool("auth_error", false)
		if time.Now().After(due) && !blocked && s.Management == "managed" {
			if uploader == nil ||
				uploader.config["center_url"] != w.config["center_url"] ||
				uploader.config["node_id"] != w.config["node_id"] ||
				uploader.config["registration_id"] != w.config["registration_id"] ||
				uploader.config["node_token"] != w.config["node_token"] {
				closeUploader()
				uploader = w
			}
			due = time.Now().Add(a.opts.SyncInterval)
			p, done, e := uploader.poster(12 * time.Second)
			if e == nil {
				sent, e := col.UploadOnce(ctx, p)
				done()
				if ctx.Err() != nil {
					return
				}
				if authFailure(e) {
					select {
					case ch <- notice{bindingTag(w.config), mapString(w.config, "center_url", ""), e}:
					case <-ctx.Done():
						return
					}
				}
				if e != nil {
					_ = col.SetError(Redact(e.Error(), w.config))
				}
				if sent == activity.UploadBatchSize {
					due = time.Now().Add(250 * time.Millisecond)
				}
			}
		}
		if st, e := col.Status(); e == nil {
			_ = a.ledger.SetMeta(map[string]any{"activity": st})
		}
		delay := time.Second
		if more {
			delay = 50 * time.Millisecond
		}
		if !due.IsZero() && time.Until(due) > 0 {
			delay = min(delay, time.Until(due))
		}
		sleepCtx(ctx, delay)
	}
}
