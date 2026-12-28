package agent

import (
	"context"
	"time"
)

func (a *Coordinator) clearIdentity() error {
	if token := mapString(a.config, "node_token", ""); token != "" {
		a.config["rebind_key"] = hashText("rebind|" + hashText(token))
	}
	delete(a.config, "node_token")
	return a.Save()
}

func (a *Coordinator) finishDetach(ctx context.Context, notify bool) (map[string]any, error) {
	if err := a.intent("detach", "local", 0); err != nil {
		return nil, err
	}
	if mapString(a.config, "node_id", "") != "" {
		if err := a.detachState(ctx); err != nil {
			return nil, err
		}
	}
	if notify {
		if p, done, e := a.poster(5 * time.Second); e == nil {
			_, _ = p.Post(ctx, "/api/agent/revoked", map[string]any{"protocol": Protocol, "node_id": a.config["node_id"], "registration_id": a.config["registration_id"]}, true)
			done()
		}
	}
	if err := a.ledger.SetMeta(map[string]any{"management": "standalone", "pending_op": nil, "registration_payload": nil, "registration_aliases": nil, "registration_fingerprint": nil, "sync_error": "", "apply_error": "", "conflict": "", "auth_error": false}); err != nil {
		return nil, err
	}
	if err := a.clearIdentity(); err != nil {
		return nil, err
	}
	sum, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	return map[string]any{"node_id": a.config["node_id"], "status": "detached", "ledger_preserved": a.ledger.Path(), "pending_batches": sum.PendingBatches, "unpackaged_rows": sum.UnpackagedRows, "pending_bytes": sum.PendingBytes}, nil
}

func (a *Coordinator) Detach(ctx context.Context, force bool) (map[string]any, error) {
	s, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	if s.Management == "standalone" {
		return map[string]any{"status": "detached"}, nil
	}
	if s.Pending != nil && s.Pending.Kind == "detach" && s.Pending.Stage == "local" {
		return a.finishDetach(ctx, false)
	}
	if s.AppliedRevision > 0 {
		if _, err := a.SampleOnce(ctx, true); err != nil && !force {
			return nil, agentErr("最后采样失败，可能有统计缺口，未解绑：%v", err)
		}
	}
	if force {
		return a.finishDetach(ctx, false)
	}
	if mapString(a.config, "node_id", "") == "" {
		return nil, agentErr("请先查询或取消原注册请求")
	}
	if err := a.intent("detach", "verify", 0); err != nil {
		return nil, err
	}
	clearVerify := func() {
		_ = a.ledger.SetMeta(map[string]any{"pending_op": nil})
	}
	for {
		result, err := a.syncLocked(ctx, true, false)
		if err != nil {
			clearVerify()
			return nil, agentErr("解绑未确认，保留本机配置，请重试：%v", err)
		}
		if result["status"] == "detached" {
			return result, nil
		}
		if !mapBool(result, false, "history_detach") {
			clearVerify()
			return nil, agentErr("请先升级中控以保留历史，或明确选择仅本机解绑")
		}
		sum, err := a.ledger.Summary()
		if err != nil {
			clearVerify()
			return nil, err
		}
		if sum.PendingBatches+sum.UnpackagedRows == 0 {
			break
		}
		if sum.Rejected > 0 || result["acknowledged_batches"] == 0 {
			clearVerify()
			return nil, agentErr("仍有 %d 批未确认，不能正常解绑", sum.PendingBatches)
		}
	}
	if err := a.intent("detach", "submitted", 0); err != nil {
		return nil, err
	}
	p, done, err := a.poster(12 * time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	resp, err := p.Post(ctx, "/api/agent/detach", map[string]any{"protocol": Protocol, "node_id": a.config["node_id"], "registration_id": a.config["registration_id"]}, true)
	if err != nil && !revoked(err, a.config) {
		return nil, err
	}
	if err == nil && (resp["ok"] != true || resp["node_id"] != a.config["node_id"] || resp["registration_id"] != a.config["registration_id"]) {
		return nil, agentErr("解绑响应未能验证当前绑定")
	}
	return a.finishDetach(ctx, true)
}
