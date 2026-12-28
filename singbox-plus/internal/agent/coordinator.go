package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"sort"
	"time"
)

func managedDigest(raw any) (string, error) {
	users, err := ValidatedUsers(raw, true)
	if err != nil {
		return "", err
	}
	sort.Slice(users, func(i, j int) bool { return users[i]["id"].(string) < users[j]["id"].(string) })
	b, err := store.CanonicalJSON(users)
	if err != nil {
		return "", err
	}
	return hashText(string(b)), nil
}
func hashText(text string) string { v := sha256.Sum256([]byte(text)); return hex.EncodeToString(v[:]) }

func (a *Coordinator) operation(kind, stage string, rev int64) *store.Operation {
	return &store.Operation{ID: mapString(a.config, "registration_id", "") + "-" + kind, Kind: kind, Stage: stage, Binding: mapString(a.config, "registration_id", ""), Revision: rev}
}
func (a *Coordinator) intent(kind, stage string, rev int64) error {
	return a.ledger.SetMeta(map[string]any{"pending_op": a.operation(kind, stage, rev)})
}

// Only the migration reads v1 control flags. After this transition identity
// changes are rare and all progress is committed in the ledger.
func (a *Coordinator) migrate() error {
	s, err := a.ledger.Summary()
	if err != nil {
		return err
	}
	cfg := a.config
	if s.Management == "" {
		mode := "registering"
		meta := map[string]any{}
		switch {
		case mapBool(cfg, false, "detached"):
			mode = "standalone"
		case mapString(cfg, "node_id", "") == "":
			if cfg["registration_payload"] == nil {
				return agentErr("缺少原注册请求，已保留账本")
			}
			meta["pending_op"] = a.operation("join", "submitted", 0)
		case s.AppliedRevision > 0:
			mode = "managed"
		}
		for _, k := range []string{"registration_payload", "registration_aliases", "registration_fingerprint"} {
			if cfg[k] != nil {
				meta[k] = cfg[k]
			}
		}
		if mode != "standalone" {
			state, e := a.readState()
			if e != nil {
				return e
			}
			mg, _ := state["management"].(map[string]any)
			rev, _ := parseInt64Exact(mg["revision"])
			inProgress, _ := parseInt64Exact(mg["applying_revision"])
			if rev > 0 && rev == s.AppliedRevision && inProgress == 0 {
				if mapString(mg, "node_id", "") != mapString(cfg, "node_id", "") {
					return agentErr("配置与账本身份不一致，请核对备份")
				}
				d, e := managedDigest(state["users"])
				if e != nil {
					return e
				}
				meta["managed_digest"] = d
			}
			if inProgress > 0 || rev > s.AppliedRevision {
				meta["pending_op"] = a.operation("apply", "verify", max(rev, inProgress))
			}
			if mapBool(cfg, false, "detaching") || mapBool(cfg, false, "remote_detached") {
				meta["pending_op"] = a.operation("detach", "verify", 0)
			}
		}
		meta["management"] = mode
		if err = a.ledger.SetMeta(meta); err != nil {
			return err
		}
	}
	if s.Pending != nil && s.Pending.Binding != mapString(cfg, "registration_id", "") {
		return agentErr("未完成操作属于其他绑定，请核对身份和账本备份")
	}
	dirty := false
	for _, k := range []string{"script_path", "status", "detached", "remote_detached", "detaching", "registration_payload", "registration_aliases", "registration_fingerprint"} {
		if _, ok := cfg[k]; ok {
			delete(cfg, k)
			dirty = true
		}
	}
	if mapString(cfg, "activity_db_path", "") == "" && mapString(cfg, "node_id", "") != "" {
		cfg["activity_db_path"] = store.ActivityBoltPath(a.ledger.Path(), mapString(cfg, "node_id", "")+"@"+mapString(cfg, "center_url", ""))
		dirty = true
	}
	if s.Management == "standalone" && cfg["node_token"] != nil {
		return a.clearIdentity()
	}
	if s.Pending != nil && s.Pending.Kind == "join" && mapString(cfg, "node_id", "") != "" {
		if err := a.ledger.SetMeta(map[string]any{"pending_op": nil, "registration_payload": nil}); err != nil {
			return err
		}
	}
	if dirty {
		return a.Save()
	}
	return nil
}

func authFailure(err error) bool {
	var e *TransportError
	return errors.As(err, &e) && (e.Code == "node_unknown" || e.Code == "auth_invalid" || e.Status == 401 || e.Status == 403 || e.Status == 410)
}

func (a *Coordinator) SyncOnce(ctx context.Context, force, apply bool) (res map[string]any, err error) {
	defer func() {
		if err != nil && ctx.Err() == nil {
			fields := map[string]any{"error_at": time.Now().Unix(), "sync_error": Redact(err.Error(), a.config)}
			if authFailure(err) {
				fields["auth_error"] = true
			}
			_ = a.ledger.SetMeta(fields)
		}
	}()
	s, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	if s.Management == "standalone" {
		return nil, agentErr("当前未绑定")
	}
	if s.Pending != nil && s.Pending.Kind == "detach" && s.Pending.Stage == "submitted" {
		return a.Detach(ctx, false)
	}
	if s.Pending != nil && s.Pending.Kind == "apply" && s.Pending.Revision > s.AppliedRevision {
		// Do not advance or reapply an unverified revision from disk.
		if err := a.ledger.SetMeta(map[string]any{"target_revision": s.Pending.Revision}); err != nil {
			return nil, err
		}
	}
	blocked, err := a.ledger.MetaBool("auth_error", false)
	if err != nil {
		return nil, err
	}
	if blocked && mapString(a.config, "node_id", "") != "" {
		if _, err := a.WaitChanges(ctx, true); err != nil {
			return nil, err
		}
		if a.config["node_token"] == nil {
			return map[string]any{"status": "detached"}, nil
		}
	}
	return a.syncLocked(ctx, force, apply)
}
