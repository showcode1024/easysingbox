// Package inventory defines exactly what a managed server may advertise.
package inventory

import (
	"fmt"
	"strings"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

// Managed reports whether a node type is managed by the center panel.
func Managed(kind string) bool {
	return schema.IsManagedProtocol(kind)
}

// Enabled returns only enabled user records from state.
func Enabled(state map[string]any) []any {
	users, ok := state["users"].([]any)
	if !ok {
		return nil
	}
	result := make([]any, 0, len(users))
	for _, raw := range users {
		if u, ok := raw.(map[string]any); !ok || schema.IsUserEnabled(u) {
			result = append(result, raw)
		}
	}
	return result
}

func field(v any, limit int) string {
	s, _ := v.(string)
	return fsutil.TruncateRunes(s, limit)
}

// Inbounds extracts center-managed (VLESS/TUIC/SS-2022/Snell) inbound descriptors
// matching the center-panel.py contract (field lengths, control/URL delimiters).
func Inbounds(state map[string]any) ([]map[string]any, error) {
	nodes, ok := state["nodes"].([]any)
	if !ok {
		return nil, fmt.Errorf("入口清单缺失或损坏")
	}
	result := make([]map[string]any, 0, len(nodes))
	for _, raw := range nodes {
		n, ok := raw.(map[string]any)
		if !ok || field(n["type"], 64) == "" {
			return nil, fmt.Errorf("入口记录无效")
		}
		kind := field(n["type"], 64)
		if !Managed(kind) {
			continue
		}
		proto := schema.Protocol(kind)
		port, err := schema.ParsePort(n["port"])
		name, tag := field(n["name"], 160), field(n["tag"], 160)
		if err != nil || name == "" || tag == "" {
			return nil, fmt.Errorf("入口名、标签或端口无效")
		}
		server := field(state["server_ip"], 253)
		if strings.ContainsAny(server, " \t\r\n/?#@\\") {
			return nil, fmt.Errorf("服务器地址含非法字符")
		}
		switch proto {
		case "ss2022":
			serverKey := field(state["ss2022_pass"], 64)
			if serverKey == "" || !schema.IsValidSS2022Pass(serverKey) {
				return nil, fmt.Errorf("SS-2022 服务端密钥无效")
			}
			result = append(result, map[string]any{
				"type": kind, "name": name, "tag": tag, "port": port,
				"server": server, "method": paths.SS2022Method, "server_key": serverKey,
			})
		case "snell":
			psk := field(n["psk"], 255)
			if psk == "" {
				psk = field(state["snell_psk"], 255)
			}
			if !schema.IsValidSnellPSK(psk) {
				return nil, fmt.Errorf("Snell PSK 无效")
			}
			result = append(result, map[string]any{
				"type": kind, "name": name, "tag": tag, "port": port,
				"server": server, "psk": psk, "version": paths.SnellVersion, "mode": paths.SnellMode,
			})
		default:
			tuic := proto == "tuic"
			sni, key, sid := field(state["reality_sni"], 253), field(state["public_key"], 253), field(state["short_id"], 253)
			if tuic {
				sni, key, sid = field(state["tuic_sni"], 253), "", ""
			}
			if strings.ContainsAny(sni, " \t\r\n/?#@\\") {
				return nil, fmt.Errorf("入口 SNI 含非法字符")
			}
			result = append(result, map[string]any{"type": kind, "name": name, "tag": tag, "port": port,
				"server": server, "sni": sni, "public_key": key, "short_id": sid, "skip_cert_verify": tuic})
		}
	}
	return result, nil
}
