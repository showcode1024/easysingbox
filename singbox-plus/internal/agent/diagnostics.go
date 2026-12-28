package agent

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"net"
	"net/url"
	"time"
)

// A new origin receives only a one-time code and fresh challenge. It must
// prove possession of the original binding before receiving a bearer token.
func (a *Coordinator) changeAddress(ctx context.Context, cmd Command) (map[string]any, error) {
	s, err := a.ledger.Summary()
	if err != nil {
		return nil, err
	}
	if s.Management != "managed" || s.Pending != nil {
		return nil, agentErr("请先完成当前接入或解绑操作")
	}
	origin, err := ValidateOrigin(cmd.URL, a.opts.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	nonce, err := store.NewRandomHex64()
	if err != nil {
		return nil, err
	}
	token := mapString(a.config, "node_token", "")
	tr, err := NewTransport(origin, token, a.opts.Version, a.opts.AllowLoopbackHTTP, 12*time.Second)
	if err != nil {
		return nil, err
	}
	defer tr.Close()
	target, err := tr.Post(ctx, "/api/agent/preflight", map[string]any{"protocol": Protocol, "join_code": cmd.Code, "nonce": nonce}, false)
	if err != nil {
		return nil, err
	}
	id := mapString(a.config, "node_id", "")
	if target["node_id"] != id || !hmac.Equal([]byte(proof(hashText(token), nonce, origin, id)), []byte(mapString(target, "proof", ""))) {
		return nil, agentErr("无法验证原中控和服务器，未发送节点凭据，请检查域名或重新接入")
	}
	resp, err := tr.Post(ctx, "/api/agent/sync", map[string]any{"protocol": Protocol, "node_id": id, "address_code": cmd.Code,
		"coordinator": true, "applied_revision": s.AppliedRevision, "managed_digest": s.ManagedDigest, "agent_version": a.opts.Version,
		"pending_batches": s.PendingBatches, "pending_bytes": s.PendingBytes, "service_running": a.isRunning()}, true)
	if err != nil {
		return nil, err
	}
	if resp["node_id"] != id || resp["status"] != "active" || resp["address_confirmed"] != true || mapString(resp, "conflict", "") != "" {
		return nil, agentErr("新地址未确认同步，已保留原配置")
	}
	next := a.Config()
	next["center_url"] = origin
	if err := AtomicJSON(a.configPath, next); err != nil {
		return nil, err
	}
	a.config = next
	if a.transport != nil {
		a.transport.Close()
		a.transport = nil
	}
	a.syncedInboundsHash = ""
	return map[string]any{"center_url": origin, "status": "managed"}, nil
}

func (a *Coordinator) diagnose(ctx context.Context) (map[string]any, error) {
	st, err := Snapshot(a.configPath, a.opts)
	if err != nil {
		return nil, err
	}
	_, e := a.readState()
	st["state_readable"] = e == nil
	u, e := url.Parse(mapString(a.config, "center_url", ""))
	if e != nil {
		return nil, e
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	probe, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	conn, e := (&net.Dialer{}).DialContext(probe, "tcp", net.JoinHostPort(u.Hostname(), port))
	st["network"] = e == nil
	if e == nil {
		defer conn.Close()
		if u.Scheme == "https" {
			tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname()})
			defer tlsConn.Close()
			e = tlsConn.HandshakeContext(probe)
			st["tls"] = e == nil
		}
	}
	if e == nil && a.config["node_token"] != nil && a.config["node_id"] != nil {
		p, closeP, err := a.poster(5 * time.Second)
		if err != nil {
			return nil, err
		}
		defer closeP()
		_, e = p.Post(probe, "/api/agent/wait", map[string]any{"protocol": Protocol, "node_id": a.config["node_id"], "timeout": 1, "applied_revision": st["applied_revision"]}, true)
		st["authentication"] = e == nil
	}
	if e != nil {
		st["diagnostic_error"] = Redact(e.Error(), a.config)
	}
	return st, nil
}
