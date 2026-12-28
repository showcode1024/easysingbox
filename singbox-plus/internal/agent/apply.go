package agent

import (
	"context"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/inventory"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"math"
	"os"
	"strings"
	"time"
)

// PrepareDesired validates a center desired snapshot and records alias mappings before applying.
func (a *Coordinator) PrepareDesired(ctx context.Context, desired map[string]any) (map[string]any, error) {
	if desired == nil || mapString(desired, "node_id", "") != mapString(a.config, "node_id", "") {
		return nil, agentErr("Desired configuration belongs to another node")
	}
	revision, err := requireInt64(desired["revision"], "desired revision", 1, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	users, err := ValidatedUsers(desired["users"], true)
	if err != nil {
		return nil, err
	}
	currentRev, err := a.ledger.MetaInt64("applied_revision", 0)
	if err != nil {
		return nil, err
	}
	if revision < currentRev {
		return nil, agentErr("Center offered an older configuration revision")
	}

	state, err := a.readState()
	if err != nil {
		return nil, err
	}
	mgmt, _ := state["management"].(map[string]any)
	var knownRevs []int64
	if mgmt != nil {
		if v, ok := parseInt64Exact(mgmt["revision"]); ok && v >= 1 {
			knownRevs = append(knownRevs, v)
		}
		if v, ok := parseInt64Exact(mgmt["applying_revision"]); ok && v >= 1 {
			knownRevs = append(knownRevs, v)
		}
	}
	managedHere := mgmt != nil &&
		mapString(mgmt, "mode", "") == "managed" &&
		mapString(mgmt, "node_id", "") == mapString(a.config, "node_id", "") &&
		len(knownRevs) > 0

	stateUsers, _ := state["users"].([]any)
	if stateUsers == nil {
		stateUsers = []any{}
	}
	if mgmt != nil && mapString(mgmt, "node_id", "") != "" && mgmt["node_id"] != a.config["node_id"] {
		return nil, agentErr("本机状态属于其他绑定")
	}
	if managedHere {
		if _, err := ValidatedUsers(stateUsers, true); err != nil {
			return nil, err
		}
		maxKnown := knownRevs[0]
		for _, r := range knownRevs[1:] {
			if r > maxKnown {
				maxKnown = r
			}
		}
		if revision == maxKnown && mgmt["applying_revision"] == nil {
			incoming, e := managedDigest(users)
			if e != nil {
				return nil, e
			}
			local, e := managedDigest(stateUsers)
			if e != nil {
				return nil, e
			}
			if local != incoming {
				return nil, agentErr("同一版本用户摘要不同，请在中控确认冲突")
			}
		}
		if revision < maxKnown {
			return nil, agentErr("Center offered a revision older than the locally managed state")
		}
	}
	if currentRev == 0 && !managedHere {
		if regFP, e := a.ledger.MetaString("registration_fingerprint", ""); e != nil {
			return nil, e
		} else if regFP != "" {
			curFP, err := Fingerprint(inventory.Enabled(state))
			if err != nil {
				return nil, err
			}
			if curFP != regFP {
				return nil, agentErr("Local users changed after registration, before initial center sync. Review local users and reconnect")
			}
		}
	}

	byUUID := make(map[string]string, len(users))
	desiredIDs := make(map[string]struct{}, len(users))
	for _, u := range users {
		uid := u["id"].(string)
		byUUID[u["uuid"].(string)] = uid
		desiredIDs[uid] = struct{}{}
	}
	var importedAliases map[string]string
	if err := a.ledger.ReadMeta("registration_aliases", &importedAliases); err != nil && !os.IsNotExist(err) {
		return nil, err
	}

	var aliases []store.AliasEntry
	currentKeys := make(map[string]struct{}, len(stateUsers))
	for _, rawLocal := range stateUsers {
		local, ok := rawLocal.(map[string]any)
		if !ok {
			continue
		}
		oldKey := mapString(local, "stats_key", "")
		if oldKey == "" {
			oldKey = mapString(local, "name", "")
		}
		if oldKey != "" {
			currentKeys[oldKey] = struct{}{}
		}
		var identity string
		if currentRev > 0 || managedHere {
			identity = mapString(local, "id", "")
		}
		if !UserIDRe.MatchString(identity) {
			identity = importedAliases[mapString(local, "name", "")]
			if _, inDesired := desiredIDs[identity]; !inDesired {
				identity = byUUID[strings.ToLower(mapString(local, "uuid", ""))]
			}
		}
		if identity != "" && oldKey != "" {
			aliases = append(aliases, store.AliasEntry{
				StatsKey:         oldKey,
				UserID:           identity,
				BaselineRequired: true,
			})
		}
	}
	for _, u := range users {
		uid := u["id"].(string)
		_, inCurrent := currentKeys[uid]
		aliases = append(aliases, store.AliasEntry{
			StatsKey:         uid,
			UserID:           uid,
			BaselineRequired: inCurrent,
		})
	}

	unlock, err := AcquireFileLock(ctx, a.ledger.LogicalPath()+".sample.lock", 8*time.Second)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := a.ledger.Remember(aliases); err != nil {
		return nil, err
	}
	if err := a.intent("apply", "prepared", revision); err != nil {
		return nil, err
	}

	return map[string]any{
		"node_id":  desired["node_id"],
		"revision": revision,
		"users":    users,
	}, nil
}

// ApplyDesired serializes the binding check, local commit and ledger confirmation.
func (a *Coordinator) ApplyDesired(ctx context.Context, desired map[string]any) (bool, error) {
	unlock, err := configLock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	manager := a.manager()
	if err := manager.Recover(ctx); err != nil {
		return false, err
	}
	if err := a.checkIdentity(); err != nil {
		return false, err
	}
	payload, err := a.PrepareDesired(ctx, desired)
	if err != nil {
		return false, err
	}
	revision := payload["revision"].(int64)
	appliedRev, err := a.ledger.MetaInt64("applied_revision", 0)
	if err != nil {
		return false, err
	}
	if revision == appliedRev {
		return false, a.ledger.SetMeta(map[string]any{"pending_op": nil})
	}

	state, err := a.readState()
	if err != nil {
		return false, err
	}
	entries := payload["users"].([]map[string]any)
	for _, u := range entries {
		u["stats_key"] = u["id"]
	}
	state["users"] = entries
	state["management"] = map[string]any{"mode": "managed", "node_id": payload["node_id"], "revision": revision}
	if err := manager.Apply(ctx, state, false); err != nil {
		return false, err
	}
	digest, err := managedDigest(payload["users"])
	if err != nil {
		return false, err
	}
	meta := map[string]any{
		"pending_op":               nil,
		"managed_digest":           digest,
		"registration_aliases":     nil,
		"registration_fingerprint": nil,
		"applied_revision":         revision,
		"apply_error":              "",
		"last_apply_at":            time.Now().Unix(),
	}
	if appliedRev == 0 {
		if _, err = a.SampleOnce(ctx, true); err != nil {
			// Retry once after a brief pause for Stats API startup; if it still fails,
			// still record the committed revision so live config and ledger stay aligned.
			if sleepCtx(ctx, 300*time.Millisecond) {
				_, err = a.SampleOnce(ctx, true)
			}
			if err != nil {
				meta["collector_error"] = Redact(err.Error(), a.config)
				meta["error_at"] = time.Now().Unix()
			}
		}
	}
	if err := a.ledger.SetMeta(meta); err != nil {
		return false, err
	}
	return true, nil
}
