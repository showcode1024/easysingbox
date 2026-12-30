// Package config renders and commits the same local state for standalone and
// managed installations. Only the user list is supplied by the center.
package config

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
)

type object = map[string]any

const method = paths.SS2022Method

type Paths struct{ State, Core, Cert, Key, SNI, Data, Info, YAML, Binary, Root string }

func Layout(root, state string) Paths {
	dir := filepath.Dir(state)
	resolve := func(rel string) string {
		if root == "" {
			return rel
		}
		return filepath.Join(root, strings.TrimLeft(rel, "/"))
	}
	return Paths{
		State: state, Core: filepath.Join(dir, "config.json"),
		Cert: filepath.Join(dir, "cert", "tuic.crt"), Key: filepath.Join(dir, "cert", "tuic.key"), SNI: filepath.Join(dir, "cert", "tuic.sni"),
		Data: resolve("/var/lib/sing-box"), Info: resolve("/root/singbox-node-info.txt"), YAML: resolve("/root/singbox-nodes.yaml"), Binary: resolve("/usr/local/bin/sing-box"), Root: root,
	}
}

func str(m object, k string) string { v, _ := m[k].(string); return v }
func get(m object, key string, fallback any) any {
	if m[key] != nil {
		return m[key]
	}
	return fallback
}
func protocol(n object) string { return schema.Protocol(str(n, "type")) }
func port(m object) int {
	p, err := schema.ParsePort(m["port"])
	if err != nil {
		return 0
	}
	return p
}
func targetPort(m object) int {
	p, err := schema.ParsePort(m["target_port"])
	if err != nil {
		return 0
	}
	return p
}
func forwardNetwork(n object) (string, error) {
	netProto := str(n, "protocol")
	if netProto == "" {
		return "tcp+udp", nil
	}
	if netProto != "tcp" && netProto != "udp" && netProto != "tcp+udp" {
		return "", fmt.Errorf("转发协议必须为 tcp、udp 或 tcp+udp")
	}
	return netProto, nil
}
func nodeNetwork(n object) string {
	if protocol(n) == "forward" {
		if netProto, err := forwardNetwork(n); err == nil {
			return netProto
		}
		return "tcp+udp"
	}
	return schema.Network(str(n, "type"))
}
func records(s object, key string) []object {
	out := []object{}
	if items, ok := s[key].([]object); ok {
		return items
	}
	raw, _ := s[key].([]any)
	for _, v := range raw {
		item, _ := v.(object)
		out = append(out, item)
	}
	return out
}
func active(s object) []object {
	var result []object
	for _, u := range records(s, "users") {
		if schema.IsUserEnabled(u) {
			result = append(result, u)
		}
	}
	return result
}
func inbound(s, n object, users []object, p Paths) (object, error) {
	kind := protocol(n)
	in := object{"type": kind, "tag": n["tag"], "listen": "::", "listen_port": port(n)}
	switch kind {
	case "forward":
		target := str(n, "target")
		if err := schema.ValidateHost(target); err != nil {
			return nil, fmt.Errorf("转发目标地址无效")
		}
		tp, err := schema.ParsePort(n["target_port"])
		if err != nil {
			return nil, fmt.Errorf("转发目标端口无效")
		}
		netProto, err := forwardNetwork(n)
		if err != nil {
			return nil, err
		}
		in["type"] = "direct"
		in["override_address"] = target
		in["override_port"] = tp
		if netProto == "tcp" || netProto == "udp" {
			in["network"] = netProto
		}
	case "ss2022":
		if len(users) == 0 {
			return nil, nil
		}
		serverKey := schema.NodeServerKey(s, n)
		if !schema.IsValidSS2022Pass(serverKey) {
			return nil, fmt.Errorf("SS-2022 服务端密钥无效")
		}
		auth := make([]object, 0, len(users))
		seenKeys := map[string]bool{}
		for _, u := range users {
			userKey := str(u, "ss2022_pass")
			if !schema.IsValidSS2022Pass(userKey) {
				return nil, fmt.Errorf("用户 %s 缺少有效的 SS-2022 密钥", str(u, "name"))
			}
			if seenKeys[userKey] {
				return nil, fmt.Errorf("用户 SS-2022 密钥重复: %s", str(u, "name"))
			}
			seenKeys[userKey] = true
			auth = append(auth, object{"name": get(u, "stats_key", u["name"]), "password": userKey})
		}
		in["type"] = "shadowsocks"
		in["method"] = method
		in["password"] = serverKey
		in["users"] = auth
	case "snell":
		if len(users) == 0 {
			return nil, nil
		}
		in["version"] = paths.SnellVersion
		in["mode"] = paths.SnellMode
		in["psk"] = get(n, "psk", s["snell_psk"])
		if str(in, "psk") == "" {
			return nil, fmt.Errorf("缺少 Snell PSK")
		}
		auth := make([]object, 0, len(users))
		seenKeys := map[string]bool{}
		for _, u := range users {
			userKey := str(u, "snell_userkey")
			if !schema.IsValidSnellUserKey(userKey) {
				return nil, fmt.Errorf("用户 %s 缺少有效的 Snell userkey", str(u, "name"))
			}
			if seenKeys[userKey] {
				return nil, fmt.Errorf("用户 Snell userkey 重复: %s", str(u, "name"))
			}
			seenKeys[userKey] = true
			auth = append(auth, object{"name": get(u, "stats_key", u["name"]), "userkey": userKey})
		}
		in["users"] = auth
	case "vless", "tuic":
		if len(users) == 0 {
			return nil, nil
		}
		auth := []object{}
		for _, u := range users {
			entry := object{"name": get(u, "stats_key", u["name"]), "uuid": u["uuid"]}
			if kind == "vless" {
				entry["flow"] = "xtls-rprx-vision"
			} else {
				entry["password"] = schema.NodeTUICPass(n, str(u, "tuic_pass"))
			}
			auth = append(auth, entry)
		}
		in["users"] = auth
		sni := schema.NodeSNI(s, n)
		if kind == "vless" {
			in["tls"] = object{"enabled": true, "server_name": sni, "reality": object{
				"enabled": true, "handshake": object{"server": sni, "server_port": 443},
				"private_key": schema.NodeRealityPrivateKey(s, n), "short_id": []any{schema.NodeRealityShortID(s, n)}}}
		} else {
			in["congestion_control"] = "bbr"
			in["auth_timeout"] = "3s"
			in["zero_rtt_handshake"] = false
			in["heartbeat"] = "10s"
			in["tls"] = object{"enabled": true, "server_name": sni, "alpn": []string{"h3"}, "certificate_path": p.Cert, "key_path": p.Key}
		}
	default:
		return nil, fmt.Errorf("未知入口协议 %q", kind)
	}
	return in, nil
}

func landing(s, l object) (object, error) {
	if l == nil || str(l, "server") == "" || port(l) < 1 || port(l) > 65535 {
		return nil, fmt.Errorf("落地引用或地址无效")
	}
	if err := schema.ValidateHost(str(l, "server")); err != nil {
		return nil, fmt.Errorf("落地地址格式无效")
	}
	out := object{"tag": paths.OutboundPrefix + str(l, "id"), "type": get(l, "type", "vless"), "server": l["server"], "server_port": port(l)}
	switch out["type"] {
	case "tuic":
		if str(l, "uuid") == "" || str(l, "password") == "" {
			return nil, fmt.Errorf("TUIC 落地缺少凭据")
		}
		if l["udp_over_stream"] == true && str(l, "udp_relay_mode") != "" {
			return nil, fmt.Errorf("TUIC 落地不能同时启用 udp_over_stream 与 udp_relay_mode")
		}
		out["uuid"] = l["uuid"]
		out["password"] = l["password"]
		out["congestion_control"] = get(l, "congestion_control", "bbr")
		out["zero_rtt_handshake"] = false
		out["heartbeat"] = "10s"
		out["tls"] = object{"enabled": true, "server_name": get(l, "sni", l["server"]), "insecure": get(l, "insecure", false), "alpn": get(l, "alpn", []string{"h3"})}
		if l["udp_over_stream"] == true {
			out["udp_over_stream"] = true
		} else {
			out["udp_relay_mode"] = get(l, "udp_relay_mode", "native")
		}
	case "vless":
		out["uuid"] = get(l, "uuid", s["uuid"])
		out["flow"] = "xtls-rprx-vision"
		out["packet_encoding"] = "xudp"
		out["tls"] = object{"enabled": true, "server_name": get(l, "sni", s["reality_sni"]),
			"utls":    object{"enabled": true, "fingerprint": get(l, "fingerprint", "chrome")},
			"reality": object{"enabled": true, "public_key": get(l, "public_key", s["public_key"]), "short_id": get(l, "short_id", s["short_id"])}}
	case "socks":
		out["version"] = "5"
		if str(l, "username") != "" {
			out["username"] = l["username"]
			out["password"] = get(l, "password", "")
		} else if str(l, "password") != "" {
			return nil, fmt.Errorf("SOCKS5 落地缺少用户名")
		}
	case "shadowsocks":
		ssMethod := strings.ToLower(str(l, "method"))
		if ssMethod == "" || (ssMethod != "none" && str(l, "password") == "") {
			return nil, fmt.Errorf("Shadowsocks 落地缺少加密方式或密码")
		}
		if ssMethod == "none" && str(l, "password") != "" {
			return nil, fmt.Errorf("Shadowsocks none 模式不接受密码")
		}
		out["method"] = ssMethod
		out["password"] = get(l, "password", "")
	default:
		return nil, fmt.Errorf("未知落地协议")
	}
	return out, nil
}

func Render(s object, p Paths) ([]byte, error) {
	users := active(s)
	if s["users"] == nil || s["nodes"] == nil {
		return nil, fmt.Errorf("缺少节点或用户清单")
	}
	stats := []string{}
	seen := map[string]bool{}
	for _, u := range users {
		k, _ := get(u, "stats_key", u["name"]).(string)
		if k == "" || seen[k] {
			return nil, fmt.Errorf("统计标识重复或为空")
		}
		seen[k] = true
		stats = append(stats, k)
	}
	inbounds, selectors := []object{}, []object{}
	tags, cn := []string{}, []string{}
	required := map[string]bool{}
	forwardRules, relays := []object{}, []object{}
	ports := map[string]bool{fmt.Sprintf("tcp:%d", paths.V2RayAPIPort): true}
	seenTags := map[string]bool{}
	for _, n := range records(s, "nodes") {
		tag, kind := str(n, "tag"), protocol(n)
		if tag == "" || port(n) < 1 || port(n) > 65535 {
			return nil, fmt.Errorf("入口标签或端口无效")
		}
		if seenTags[tag] || tag == "direct" || strings.HasPrefix(tag, paths.OutboundPrefix) || strings.HasPrefix(tag, paths.FailoverPrefix) {
			return nil, fmt.Errorf("入口标签重复或使用保留前缀: %s", tag)
		}
		seenTags[tag] = true
		var netProto string
		if kind == "forward" {
			var err error
			netProto, err = forwardNetwork(n)
			if err != nil {
				return nil, err
			}
		} else {
			netProto = schema.Network(kind)
		}
		for _, net := range []string{"tcp", "udp"} {
			if (net == "tcp" && netProto == "udp") || (net == "udp" && netProto == "tcp") {
				continue
			}
			key := fmt.Sprintf("%s:%d", net, port(n))
			if ports[key] {
				return nil, fmt.Errorf("端口冲突 %s", key)
			}
			ports[key] = true
		}
		in, err := inbound(s, n, users, p)
		if err != nil {
			return nil, err
		}
		if in == nil {
			continue
		}
		inbounds = append(inbounds, in)
		tags = append(tags, tag)
		if kind == "forward" {
			forwardRules = append(forwardRules, object{"inbound": []string{tag}, "action": "route", "outbound": "direct"})
			continue
		}
		if kind == "ss2022" && n["block_cn"] == true {
			cn = append(cn, tag)
		}
		if n["outbound_type"] != "landing" {
			continue
		}
		id, bak := str(n, "landing_id"), str(n, "backup_landing_id")
		required[id] = true
		dest := paths.OutboundPrefix + id
		if bak != "" {
			if bak == id {
				return nil, fmt.Errorf("主备落地不能相同")
			}
			required[bak] = true
			dest = paths.FailoverPrefix + tag
			selectors = append(selectors, object{"type": "selector", "tag": dest, "outbounds": []string{paths.OutboundPrefix + id, paths.OutboundPrefix + bak}, "default": paths.OutboundPrefix + id, "interrupt_exist_connections": false})
		}
		relays = append(relays, object{"inbound": []string{tag}, "action": "route", "outbound": dest})
	}
	ids := []string{}
	for id := range required {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	pool := map[string]object{}
	for _, l := range records(s, "landings") {
		lid := str(l, "id")
		if lid == "" {
			return nil, fmt.Errorf("落地 ID 不能为空")
		}
		if _, dup := pool[lid]; dup {
			return nil, fmt.Errorf("落地 ID 重复: %s", lid)
		}
		pool[lid] = l
	}
	outs := []object{{"type": "direct", "tag": "direct"}}
	for _, id := range ids {
		out, e := landing(s, pool[id])
		if e != nil {
			return nil, e
		}
		outs = append(outs, out)
	}
	outs = append(outs, selectors...)
	outboundTags := []string{}
	for _, o := range outs {
		outboundTags = append(outboundTags, str(o, "tag"))
	}
	exp := object{"v2ray_api": object{"listen": paths.V2RayAPIAddr, "stats": object{"enabled": true, "users": stats, "inbounds": tags, "outbounds": outboundTags}}}
	if len(selectors) > 0 {
		if ports[fmt.Sprintf("tcp:%d", paths.FailoverAPIPort)] || str(s, "failover_secret") == "" {
			return nil, fmt.Errorf("主备切换端口冲突或缺少密钥")
		}
		exp["clash_api"] = object{"external_controller": paths.FailoverAPIAddr, "secret": s["failover_secret"]}
	}
	route, err := routes(s, p, cn, forwardRules, relays, exp)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(object{"log": object{"level": "info", "timestamp": true}, "experimental": exp, "inbounds": inbounds, "outbounds": outs, "route": route}, "", "  ")
}

func routes(s object, p Paths, cn []string, forwardRules, relays []object, exp object) (object, error) {
	rules, sets := append([]object{}, forwardRules...), []object{}
	grouped := map[string][]string{}
	seenSets := map[string]bool{}
	for _, rs := range records(s, "routing_rule_sets") {
		action := str(rs, "action")
		rsTag := str(rs, "tag")
		if action != "block" && action != "direct" {
			return nil, fmt.Errorf("规则集动作无效")
		}
		if rsTag == "" || rsTag == "geoip-cn" || seenSets[rsTag] {
			return nil, fmt.Errorf("规则集标签为空、重复或与内置标签冲突: %s", rsTag)
		}
		seenSets[rsTag] = true
		sets = append(sets, object{"type": "remote", "tag": rsTag, "url": rs["url"], "format": rs["format"], "update_interval": get(rs, "update_interval", "1d"), "http_client": object{"engine": "go"}})
		grouped[action] = append(grouped[action], rsTag)
	}
	if len(cn) > 0 {
		sets = append(sets, object{"type": "remote", "tag": "geoip-cn", "format": "binary", "url": paths.GeoIPCNURL, "update_interval": "1d", "http_client": object{"engine": "go"}})
		rules = append(rules, object{"inbound": cn, "rule_set": []string{"geoip-cn"}, "rule_set_ip_cidr_match_source": true, "action": "reject"})
	}
	if len(sets) > 0 {
		exp["cache_file"] = object{"enabled": true, "path": filepath.Join(p.Data, "route-rule-cache.db")}
	}
	blocked, _ := s["blocked_domains"].([]any)
	direct, _ := s["direct_domains"].([]any)
	if len(blocked)+len(direct)+len(grouped) > 0 {
		rules = append(rules, object{"action": "sniff", "timeout": "300ms"})
	}
	for _, group := range []string{"block", "direct"} {
		domains := blocked
		if group == "direct" {
			domains = direct
		}
		add := func(key string, value any) {
			rule := object{key: value, "action": "reject"}
			if group == "direct" {
				rule["action"] = "route"
				rule["outbound"] = "direct"
			}
			rules = append(rules, rule)
		}
		if len(domains) > 0 {
			add("domain_suffix", domains)
		}
		if len(grouped[group]) > 0 {
			add("rule_set", grouped[group])
		}
	}
	return object{"rules": append(rules, relays...), "rule_set": sets, "final": "direct"}, nil
}
