package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/inventory"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"os"
	"path/filepath"

	"time"
)

// Register sends the durable pending registration payload to /api/agent/register.
func (a *Coordinator) Register(ctx context.Context) (map[string]any, error) {
	var payload map[string]any
	if err := a.ledger.ReadMeta("registration_payload", &payload); err != nil {
		return nil, err
	}
	p, closePoster, err := a.poster(12 * time.Second)
	if err != nil {
		return nil, err
	}
	defer closePoster()

	resp, err := p.Post(ctx, "/api/agent/register", payload, false)
	if err != nil {
		return nil, err
	}
	return a.accept(payload, resp)
}

func (a *Coordinator) accept(payload, resp map[string]any) (map[string]any, error) {
	nodeID := mapString(resp, "node_id", "")
	if nodeID != mapString(payload, "node_id", nodeID) {
		return nil, agentErr("接入目标与预检不一致")
	}
	status := mapString(resp, "status", "")
	if !NodeIDRe.MatchString(nodeID) || (status != "pending" && status != "active") {
		return nil, &TransportError{Msg: "Invalid registration response"}
	}

	regUsers := make(map[string]struct{})
	if rawUsers, ok := payload["users"].([]any); ok {
		for _, ru := range rawUsers {
			if um, ok := ru.(map[string]any); ok {
				if name := mapString(um, "name", ""); name != "" {
					regUsers[name] = struct{}{}
				}
			}
		}
	}

	aliases := make(map[string]string)
	if rawImported, exists := resp["imported"]; exists && rawImported != nil {
		impList, ok := rawImported.([]any)
		if !ok {
			return nil, &TransportError{Msg: "Invalid imported user mappings"}
		}
		for _, rawItem := range impList {
			item, ok := rawItem.(map[string]any)
			if !ok {
				return nil, &TransportError{Msg: "Invalid imported user mapping"}
			}
			oldName := mapString(item, "old_name", "")
			uid := mapString(item, "id", "")
			if _, validOld := regUsers[oldName]; !validOld || !UserIDRe.MatchString(uid) {
				return nil, &TransportError{Msg: "Invalid imported user mapping"}
			}
			if prev, dup := aliases[oldName]; dup && prev != uid {
				return nil, &TransportError{Msg: "Ambiguous imported user mapping"}
			}
			aliases[oldName] = uid
		}
	}

	fp, err := Fingerprint(payload["users"])
	if err != nil {
		return nil, err
	}
	if err = a.ledger.SetMeta(map[string]any{"registration_aliases": aliases, "registration_fingerprint": fp}); err != nil {
		return nil, err
	}
	a.config["node_id"] = nodeID
	a.config["activity_db_path"] = store.ActivityBoltPath(a.ledger.Path(), nodeID+"@"+mapString(a.config, "center_url", ""))
	if err = a.Save(); err != nil {
		return nil, err
	}
	if err = a.ledger.SetMeta(map[string]any{"registration_payload": nil, "pending_op": nil}); err != nil {
		return nil, err
	}
	return map[string]any{
		"node_id": nodeID,
		"status":  status,
	}, nil
}

func inventoryForJoin(ctx context.Context, cfg map[string]any, opts Options) (map[string]any, error) {
	state, err := ReadJSONMap(mapString(cfg, "state_path", DefaultStatePath()))
	if err != nil {
		return nil, err
	}
	users, err := ValidatedUsers(inventory.Enabled(state), false)
	if err != nil {
		return nil, err
	}
	inbounds, err := inventory.Inbounds(state)
	if err != nil {
		return nil, err
	}
	return map[string]any{"users": users, "inbounds": inbounds}, nil
}
func proof(key, nonce, origin, id string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(nonce + "|" + origin + "|" + id))
	return hex.EncodeToString(h.Sum(nil))
}

func (a *Coordinator) registrationResult(ctx context.Context, cancel bool) (bool, error) {
	var payload map[string]any
	if err := a.ledger.ReadMeta("registration_payload", &payload); err != nil {
		return false, err
	}
	p, closeP, err := a.poster(12 * time.Second)
	if err != nil {
		return false, err
	}
	defer closeP()
	resp, err := p.Post(ctx, "/api/agent/registration", map[string]any{"protocol": Protocol, "registration_id": payload["registration_id"], "node_token": payload["node_token"], "cancel": cancel}, false)
	if err != nil {
		return false, err
	}
	registered, ok := resp["registered"].(bool)
	if !ok {
		return false, agentErr("无法确认原注册结果，请升级中控")
	}
	if !registered {
		return false, nil
	}
	_, err = a.accept(payload, resp)
	return true, err
}

func (a *Coordinator) Cancel(ctx context.Context) (map[string]any, error) {
	s, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	if s.Management != "registering" {
		return nil, agentErr("当前没有未完成的接入")
	}
	if mapString(a.config, "node_id", "") == "" {
		registered, err := a.registrationResult(ctx, true)
		if err != nil {
			return nil, err
		}
		if !registered {
			return a.finishDetach(ctx, false)
		}
	}
	return a.Detach(ctx, false)
}

func Join(ctx context.Context, configPath, rawURL, code, name string, opts Options) (map[string]any, error) {
	opts = opts.withDefaults()
	origin, err := ValidateOrigin(rawURL, opts.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	prev, err := ReadJSONMap(configPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if prev != nil && (prev["node_token"] != nil || prev["registration_payload"] != nil) {
		c, err := New(configPath, opts)
		if err != nil {
			return nil, err
		}
		if mapString(c.config, "node_id", "") != "" {
			return nil, agentErr("已有绑定，请使用立即同步或先解绑")
		}
		var saved map[string]any
		if err = c.ledger.ReadMeta("registration_payload", &saved); err != nil {
			return nil, err
		}
		if c.config["center_url"] == origin && saved["join_code"] == code {
			return c.Register(ctx)
		}
		registered, err := c.registrationResult(ctx, true)
		if err != nil {
			return nil, err
		}
		if registered {
			return nil, agentErr("原注册已成功，修改目标前请先正常解绑")
		}
		result, err := c.finishDetach(ctx, false)
		if err != nil {
			return nil, err
		}
		if result["status"] != "detached" {
			return nil, agentErr("请先核实上次注册结果")
		}
		prev = c.config
	}
	nonce, err := store.NewRandomHex64()
	if err != nil {
		return nil, err
	}
	tr, err := NewTransport(origin, "", opts.Version, opts.AllowLoopbackHTTP, 12*time.Second)
	if err != nil {
		return nil, err
	}
	defer tr.Close()
	var p Poster = tr
	if opts.TransportOverride != nil {
		p = opts.TransportOverride
	}
	probe := map[string]any{"protocol": Protocol, "nonce": nonce, "join_code": code, "previous_binding": prev["registration_id"]}
	target, err := p.Post(ctx, "/api/agent/preflight", probe, false)
	if err != nil {
		return nil, agentErr("接入预检失败，请核对地址、接入码和中控版本：%v", err)
	}
	id := mapString(target, "node_id", "")
	if !NodeIDRe.MatchString(id) || target["status"] != "created" {
		return nil, agentErr("目标不可接入，请检查接入码或先升级中控")
	}
	if opts.Rebind && prev["node_id"] != id {
		return nil, agentErr("接入码不属于原服务器")
	}
	cfg := map[string]any{"protocol": Protocol, "state_path": mapString(prev, "state_path", DefaultStatePath()), "center_url": origin}
	inv, err := inventoryForJoin(ctx, cfg, opts)
	if err != nil {
		return nil, err
	}
	probe["users"] = inv["users"]
	probe["inbounds"] = inv["inbounds"]
	if opts.Choices != nil {
		probe["choices"] = opts.Choices
	}
	checked, err := p.Post(ctx, "/api/agent/preflight", probe, false)
	if err != nil {
		return nil, err
	}
	if checked["node_id"] != id {
		return nil, agentErr("接入目标已变化")
	}
	if conflicts, ok := checked["conflicts"].([]any); ok && len(conflicts) > 0 {
		return map[string]any{"status": "conflict", "conflicts": conflicts, "node_id": id}, nil
	}
	rid, err := store.NewRandomHex64()
	if err != nil {
		return nil, err
	}
	token, err := store.NewRandomHex64()
	if err != nil {
		return nil, err
	}
	if name == "" {
		name, _ = os.Hostname()
		if name == "" {
			name = "unknown"
		}
	}
	request := map[string]any{"protocol": Protocol, "join_code": code, "node_id": id, "registration_id": rid, "node_token": token, "hostname": truncateRunes(name, 253), "agent_version": opts.Version, "users": inv["users"], "inbounds": inv["inbounds"]}
	if opts.Choices != nil {
		request["choices"] = opts.Choices
	}
	history, _ := prev["previous_ledgers"].([]any)
	path := DefaultDBPath()
	if prev != nil {
		oldPath := mapString(prev, "db_path", path)
		key := mapString(prev, "rebind_key", "")
		if prev["node_id"] == nil {
			path = oldPath
		} else if prev["node_id"] == id && key != "" && hmac.Equal([]byte(proof(key, nonce, origin, id)), []byte(mapString(target, "proof", ""))) {
			path = oldPath
			physical, err := store.ResolveBoltPath(path)
			if err != nil {
				return nil, err
			}
			if st, e := os.Stat(physical); e != nil || st.Size() == 0 {
				return nil, agentErr("原账本缺失，请恢复备份")
			}
		} else {
			if opts.Rebind || prev["node_id"] == id {
				return nil, agentErr("不能核实原绑定，请核对中控和备份，旧账本已保留")
			}
			history = append(history, map[string]any{"db_path": oldPath, "node_id": prev["node_id"], "center_url": prev["center_url"], "activity_db_path": prev["activity_db_path"]})
			path = filepath.Join(filepath.Dir(oldPath), "agent-"+rid+".db")
		}
	}
	cfg["node_token"] = token
	cfg["registration_id"] = rid
	cfg["db_path"] = path
	cfg["previous_ledgers"] = history
	db, err := store.OpenLedger(path)
	if err != nil {
		return nil, err
	}
	if prev == nil {
		sum, e := db.Summary()
		if e != nil {
			return nil, e
		}
		if sum.Management != "" || sum.AppliedRevision != 0 || sum.PendingBatches+sum.UnpackagedRows != 0 || len(sum.Usage) != 0 {
			return nil, agentErr("发现未关联账本，请先恢复节点身份")
		}
	}
	oldConfigBytes, oldConfigErr := os.ReadFile(configPath)
	hadOldConfig := oldConfigErr == nil
	if err = AtomicJSON(configPath, cfg); err != nil {
		return nil, err
	}
	if err = db.StartBinding(rid, request); err != nil {
		if hadOldConfig {
			_ = os.WriteFile(configPath, oldConfigBytes, 0o600)
		} else {
			_ = os.Remove(configPath)
		}
		return nil, err
	}
	ag, err := New(configPath, opts)
	if err != nil {
		return nil, err
	}
	return ag.Register(ctx)
}
