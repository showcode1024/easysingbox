// Package inventory defines exactly what a managed server may advertise.
package inventory

import (
	"fmt"
	"strings"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/failover"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/fsutil"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/model"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
)

// Managed reports whether a node type is managed by the center panel.
func Managed(kind string) bool {
	_, ok := schema.Protocols[schema.Protocol(kind)]
	return ok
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

// EnabledUsers extracts enabled typed user records for center join import.
func EnabledUsers(state map[string]any) ([]model.InventoryUser, error) {
	rawUsers := Enabled(state)
	out := make([]model.InventoryUser, 0, len(rawUsers))
	for _, raw := range rawUsers {
		u, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("用户记录无效")
		}
		name := field(u["name"], 32)
		if !schema.NameRe.MatchString(name) {
			return nil, fmt.Errorf("用户名无效: %s", name)
		}
		item := model.InventoryUser{
			Name:         name,
			UUID:         strings.ToLower(field(u["uuid"], 64)),
			TUICPass:     field(u["tuic_pass"], 128),
			SS2022Pass:   field(u["ss2022_pass"], 64),
			SnellUserKey: field(u["snell_userkey"], 128),
		}
		for proto, spec := range schema.Protocols {
			var val string
			switch spec.CredField {
			case "uuid":
				val = item.UUID
			case "tuic_pass":
				val = item.TUICPass
			case "ss2022_pass":
				val = item.SS2022Pass
			case "snell_userkey":
				val = item.SnellUserKey
			}
			if !schema.ValidateUserCred(proto, val) {
				return nil, fmt.Errorf("用户 %s 的 %s 无效", name, spec.CredField)
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func field(v any, limit int) string {
	s, _ := v.(string)
	return fsutil.TruncateRunes(s, limit)
}

// Inbounds extracts center-managed inbound descriptors matching the shared contract.
func Inbounds(state map[string]any) ([]model.InboundInfo, error) {
	nodes, ok := state["nodes"].([]any)
	if !ok {
		return nil, fmt.Errorf("入口清单缺失或损坏")
	}
	result := make([]model.InboundInfo, 0, len(nodes))
	var status failover.Snapshot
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
		info := model.InboundInfo{
			Type:   kind,
			Name:   name,
			Tag:    tag,
			Port:   port,
			Server: server,
		}
		if backup, _ := n["backup_landing_id"].(string); backup != "" && n["outbound_type"] == "landing" {
			primary, _ := n["landing_id"].(string)
			info.Failover = status.Summary(tag, primary, backup)
		}
		switch proto {
		case "ss2022":
			serverKey := schema.NodeServerKey(state, n)
			if serverKey == "" || !schema.IsValidSS2022Pass(serverKey) {
				return nil, fmt.Errorf("SS-2022 服务端密钥无效")
			}
			info.Method = paths.SS2022Method
			info.ServerKey = serverKey
		case "snell":
			psk := field(n["psk"], 255)
			if psk == "" {
				psk = field(state["snell_psk"], 255)
			}
			if !schema.IsValidSnellPSK(psk) {
				return nil, fmt.Errorf("Snell PSK 无效")
			}
			info.PSK = psk
			info.Version = paths.SnellVersion
			info.Mode = paths.SnellMode
		default:
			tuic := proto == "tuic"
			sni := field(schema.NodeSNI(state, n), 253)
			key, sid := field(schema.NodeRealityPublicKey(state, n), 253), field(schema.NodeRealityShortID(state, n), 253)
			tuicPass := ""
			if tuic {
				key, sid = "", ""
				if p := field(n["tuic_pass"], 128); p != "" {
					if !schema.ValidateUserCred("tuic", p) {
						return nil, fmt.Errorf("TUIC 密码无效")
					}
					tuicPass = p
				}
			}
			if strings.ContainsAny(sni, " \t\r\n/?#@\\") {
				return nil, fmt.Errorf("入口 SNI 含非法字符")
			}
			info.SNI = sni
			info.PublicKey = key
			info.ShortID = sid
			info.TUICPass = tuicPass
			info.SkipCertVerify = tuic
		}
		result = append(result, info)
	}
	return result, nil
}
