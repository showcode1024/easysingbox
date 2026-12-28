package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"math"
	"time"
)

func (a *Coordinator) syncLocked(ctx context.Context, forcePackage, apply bool) (map[string]any, error) {
	if mapString(a.config, "node_id", "") == "" {
		if _, err := a.Register(ctx); err != nil {
			return nil, err
		}
	}

	if _, err := a.ledger.Package(time.Now().Unix(), forcePackage); err != nil {
		return nil, err
	}
	summary, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	inbounds, inventoryErr := a.subscriptionInbounds()
	inboundsHash := ""
	if inventoryErr == nil {
		raw, err := store.CanonicalJSON(inbounds)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(raw)
		inboundsHash = hex.EncodeToString(hash[:])
	}

	var lastSampleAt int64
	if summary.LastSampleAt != nil {
		lastSampleAt = *summary.LastSampleAt
	}
	nodeID := mapString(a.config, "node_id", "")
	payload := map[string]any{"coordinator": true, "managed_digest": summary.ManagedDigest, "batch_error": summary.BatchError, "rejected": summary.Rejected,
		"protocol":         Protocol,
		"node_id":          nodeID,
		"agent_version":    a.opts.Version,
		"applied_revision": summary.AppliedRevision,
		"apply_error":      summary.ApplyError,
		"service_running":  a.isRunning(),
		"collector_error":  summary.CollectorError,
		"last_sample_at":   lastSampleAt,
		"pending_batches":  summary.PendingBatches,
		"pending_bytes":    summary.PendingBytes, "batches": []store.Batch{},
	}
	if inventoryErr != nil {
		payload["inventory_error"] = Redact(inventoryErr.Error(), a.config)
	} else if inboundsHash != a.syncedInboundsHash {
		payload["inbounds"] = inbounds
	}
	batches, err := a.ledger.BatchesFor(payload)
	if err != nil {
		return nil, err
	}
	payload["batches"] = batches

	p, closePoster, err := a.poster(12 * time.Second)
	if err != nil {
		_ = a.ledger.SetMeta(map[string]any{"sync_error": Redact(err.Error(), a.config)})
		return nil, err
	}
	defer closePoster()

	resp, err := p.Post(ctx, "/api/agent/sync", payload, true)
	if err != nil {
		if revoked(err, a.config) {
			return a.finishDetach(ctx, true)
		}
		if ctx.Err() == nil {
			_ = a.ledger.SetMeta(map[string]any{"sync_error": Redact(err.Error(), a.config)})
		}
		return nil, err
	}

	respNodeID := mapString(resp, "node_id", "")
	respStatus := mapString(resp, "status", "")
	if respNodeID != nodeID || (respStatus != "active" && respStatus != "pending") {
		err := &TransportError{Msg: "Center returned an invalid node status"}
		_ = a.ledger.SetMeta(map[string]any{"sync_error": Redact(err.Error(), a.config)})
		return nil, err
	}

	acks, err := parseAcks(resp["ack"])
	if err != nil {
		_ = a.ledger.SetMeta(map[string]any{"sync_error": Redact(err.Error(), a.config)})
		return nil, err
	}
	rejected := map[store.Ack]string{}
	if rawRejected, exists := resp["rejected"]; exists && rawRejected != nil {
		list, ok := rawRejected.([]any)
		if !ok {
			err := &TransportError{Msg: "Center returned an invalid rejected list"}
			_ = a.ledger.SetMeta(map[string]any{"sync_error": Redact(err.Error(), a.config)})
			return nil, err
		}
		for _, item := range list {
			k, e := parseAcks([]any{item})
			if e != nil {
				return nil, e
			}
			rejected[k[0]] = Redact(mapString(item.(map[string]any), "reason", "流量批次异常"), a.config)
		}
	}
	ackedCount, err := a.ledger.Confirm(acks, rejected, batches)
	if err != nil {
		te := &TransportError{Msg: err.Error()}
		_ = a.ledger.SetMeta(map[string]any{"sync_error": Redact(te.Error(), a.config)})
		return nil, te
	}

	if inventoryErr == nil {
		a.syncedInboundsHash = inboundsHash
	}
	if err := a.ledger.SetMeta(map[string]any{
		"last_sync_at": time.Now().Unix(),
		"sync_error":   "",
	}); err != nil {
		return nil, err
	}
	target, ok := parseInt64Exact(resp["revision"])
	if !ok {
		target = summary.AppliedRevision
		if d, ok := resp["desired"].(map[string]any); ok {
			target, _ = parseInt64Exact(d["revision"])
		}
	}
	values := map[string]any{"target_revision": target, "conflict": mapString(resp, "conflict", ""), "auth_error": false, "history_detach": mapBool(resp, false, "history_detach")}
	if summary.AppliedRevision > 0 && mapBool(resp, true, "confirmed") {
		values["management"] = "managed"
	}
	if err := a.ledger.SetMeta(values); err != nil {
		return nil, err
	}
	if values["conflict"] != "" {
		return nil, agentErr("配置冲突：%s", values["conflict"])
	}
	applied := false
	if apply && resp["desired"] != nil {
		desiredMap, ok := resp["desired"].(map[string]any)
		if !ok {
			msg := Redact("Invalid desired snapshot", a.config)
			_ = a.ledger.SetMeta(map[string]any{"apply_error": msg, "apply_error_at": time.Now().Unix()})
			return nil, agentErr("Configuration was not acknowledged: %s", msg)
		}
		if respStatus != "active" {
			msg := Redact("Node is not yet active", a.config)
			_ = a.ledger.SetMeta(map[string]any{"apply_error": msg, "apply_error_at": time.Now().Unix()})
			return nil, agentErr("Configuration was not acknowledged: %s", msg)
		}
		applied, err = a.ApplyDesired(ctx, desiredMap)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			msg := Redact(err.Error(), a.config)
			_ = a.ledger.SetMeta(map[string]any{"apply_error": msg, "apply_error_at": time.Now().Unix()})
			return nil, agentErr("Configuration was not acknowledged: %s", msg)
		}
	}

	summary, err = a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	newAppliedRev := summary.AppliedRevision
	return map[string]any{
		"node_id":              nodeID,
		"status":               respStatus,
		"acknowledged_batches": ackedCount, "history_detach": resp["history_detach"], "pending_batches": summary.PendingBatches, "pending_bytes": summary.PendingBytes,
		"applied":          applied,
		"applied_revision": newAppliedRev,
	}, nil
}

func parseAcks(raw any) ([]store.Ack, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, &TransportError{Msg: "Center acknowledgement is not a list"}
	}
	out := make([]store.Ack, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, &TransportError{Msg: "Invalid center acknowledgement"}
		}
		epoch, ok := m["epoch"].(string)
		if !ok || epoch == "" {
			return nil, &TransportError{Msg: "Invalid center acknowledgement"}
		}
		seq, ok := parseInt64Exact(m["seq"])
		if !ok || seq < 1 {
			return nil, &TransportError{Msg: "Invalid center acknowledgement"}
		}
		out = append(out, store.Ack{Epoch: epoch, Seq: seq})
	}
	return out, nil
}

// WaitChanges long-polls /api/agent/wait without holding the sync lock.
func (a *Coordinator) WaitChanges(ctx context.Context, detach bool) (map[string]any, error) {
	if mapString(a.config, "node_token", "") == "" || mapString(a.config, "node_id", "") == "" {
		return map[string]any{"skipped": true}, nil
	}
	appliedRev, err := a.ledger.MetaInt64("applied_revision", 0)
	if err != nil {
		return nil, err
	}
	cursor := appliedRev
	if a.notifiedRevision > cursor {
		cursor = a.notifiedRevision
	}

	p, closePoster, err := a.poster(time.Duration(a.opts.WaitSeconds+5) * time.Second)
	if err != nil {
		return nil, err
	}
	defer closePoster()

	resp, err := p.Post(ctx, "/api/agent/wait", map[string]any{
		"protocol":         Protocol,
		"node_id":          mapString(a.config, "node_id", ""),
		"applied_revision": appliedRev,
		"timeout":          a.opts.WaitSeconds,
	}, true)
	if err != nil {
		if revoked(err, a.config) {
			if detach {
				return a.finishDetach(ctx, true)
			}
			return map[string]any{"changed": false, "detach_requested": true}, nil
		}
		return nil, err
	}

	changed, ok := resp["changed"].(bool)
	if !ok {
		return nil, &TransportError{Msg: "Invalid center change notification"}
	}
	rev, err := requireInt64(resp["revision"], "notified revision", 0, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	if changed {
		if rev <= cursor {
			resp["changed"] = false
			resp["stale_revision"] = true
			return resp, nil
		}
		a.notifiedRevision = rev
	}
	return resp, nil
}
