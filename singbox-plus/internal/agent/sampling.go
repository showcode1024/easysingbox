package agent

import (
	"context"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"strings"
	"time"
)

func (a *Coordinator) rememberState(state map[string]any) error {
	existing, err := a.ledger.Aliases()
	if err != nil {
		return err
	}
	known := make(map[string]struct{}, len(existing))
	for _, item := range existing {
		known[item.StatsKey] = struct{}{}
	}
	rawUsers, _ := state["users"].([]any)
	var toAdd []store.AliasEntry
	for _, rawU := range rawUsers {
		u, ok := rawU.(map[string]any)
		if !ok {
			continue
		}
		uid := mapString(u, "id", "")
		if !UserIDRe.MatchString(uid) {
			continue
		}
		key := mapString(u, "stats_key", "")
		if key == "" {
			key = mapString(u, "name", "")
		}
		if key == "" || strings.Contains(key, ">") {
			continue
		}
		if _, exists := known[key]; !exists {
			toAdd = append(toAdd, store.AliasEntry{
				StatsKey:         key,
				UserID:           uid,
				BaselineRequired: true,
			})
			known[key] = struct{}{}
		}
	}
	return a.ledger.Remember(toAdd)
}

// SampleOnce collects one counter snapshot from sing-box and commits it to the ledger.
func (a *Coordinator) SampleOnce(ctx context.Context, allowDetaching bool) (map[string]any, error) {
	unlock, err := AcquireFileLock(ctx, a.ledger.LogicalPath()+".sample.lock", 500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer unlock()

	summary, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	if summary.Management == "standalone" || mapString(a.config, "node_id", "") == "" || (!allowDetaching && (summary.AppliedRevision == 0 || summary.Pending != nil && summary.Pending.Kind == "detach")) {
		return map[string]any{"skipped": "waiting_for_first_sync"}, nil
	}
	sampleErr := func(orig error) (map[string]any, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := Redact(orig.Error(), a.config)
		if metaErr := a.ledger.SetMeta(map[string]any{
			"collector_error": msg, "collector_error_at": time.Now().Unix(),
			"service_running": a.isRunning(),
		}); metaErr != nil {
			return nil, agentErr("Ledger write failed; counters were not acknowledged or discarded: %v", metaErr)
		}
		return nil, &CollectorError{Msg: msg}
	}

	state, err := a.readState()
	if err != nil {
		return sampleErr(err)
	}
	if err := a.rememberState(state); err != nil {
		return sampleErr(err)
	}
	aliases, err := a.ledger.Aliases()
	if err != nil {
		return sampleErr(err)
	}
	if len(aliases) == 0 {
		return map[string]any{"skipped": "no users"}, a.ledger.SetMeta(map[string]any{"last_sample_at": time.Now().Unix(), "collector_error": ""})
	}

	before, err := a.opts.CoreProbe(a.config, false)
	if err != nil {
		return sampleErr(err)
	}
	counters, err := a.opts.Collector(ctx, a.config)
	if err != nil {
		return sampleErr(err)
	}
	after, err := a.opts.CoreProbe(a.config, true)
	if err != nil {
		return sampleErr(err)
	}
	if before != after {
		return sampleErr(collectorErr("sing-box restarted during collection; sample was not committed"))
	}

	rec, err := a.ledger.Record(before, counters, time.Now().Unix())
	if err != nil {
		return sampleErr(err)
	}
	return map[string]any{
		"sampled_at": rec.SampledAt,
		"up":         rec.Up,
		"down":       rec.Down,
	}, nil
}
