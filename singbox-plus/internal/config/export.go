package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const header = `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true

dns:
  enable: true
  listen: 0.0.0.0:1053
  ipv6: true
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  fallback:
    - 8.8.8.8
    - 1.1.1.1

`

func encode(text string) string { return strings.ReplaceAll(url.QueryEscape(text), "+", "%20") }
func nonempty(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func link(s, n, u object, name string) (object, string) {
	kind := protocol(n)
	server := str(s, "server_ip")
	host := net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port(n)))
	uid, pass := str(u, "uuid"), str(u, "tuic_pass")
	proxy := object{"name": name, "type": kind, "server": server, "port": port(n)}
	var uri string
	switch kind {
	case "vless":
		proxy["uuid"] = uid
		proxy["network"] = "tcp"
		proxy["udp"] = true
		proxy["tls"] = true
		proxy["flow"] = "xtls-rprx-vision"
		proxy["servername"] = s["reality_sni"]
		proxy["client-fingerprint"] = "chrome"
		proxy["reality-opts"] = object{"public-key": s["public_key"], "short-id": s["short_id"]}
		uri = fmt.Sprintf("vless://%s@%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none", encode(uid), host, encode(str(s, "reality_sni")), encode(str(s, "public_key")), encode(str(s, "short_id")))
	case "tuic":
		proxy["uuid"] = uid
		proxy["password"] = pass
		proxy["alpn"] = []string{"h3"}
		proxy["sni"] = s["tuic_sni"]
		proxy["skip-cert-verify"] = true
		proxy["congestion-controller"] = "bbr"
		proxy["udp-relay-mode"] = "native"
		uri = fmt.Sprintf("tuic://%s:%s@%s?congestion_control=bbr&alpn=h3&sni=%s&allow_insecure=1", encode(uid), encode(pass), host, encode(str(s, "tuic_sni")))
	case "ss2022":
		combined := str(s, "ss2022_pass") + ":" + str(u, "ss2022_pass")
		proxy["type"] = "ss"
		proxy["cipher"] = method
		proxy["password"] = combined
		proxy["udp"] = true
		uri = "ss://" + method + ":" + encode(combined) + "@" + host
	case "snell":
		proxy["psk"] = get(n, "psk", s["snell_psk"])
		proxy["userkey"] = str(u, "snell_userkey")
		proxy["version"] = 6
		proxy["mode"] = "default"
		proxy["udp"] = true
		proxy["reuse"] = true
		uri = "snell://" + encode(str(proxy, "psk")) + "@" + host + "?version=6&reuse=true&mode=default&userkey=" + encode(str(u, "snell_userkey"))
	}
	return proxy, uri + "#" + encode(str(n, "name")+"-"+str(u, "name"))
}

func nodeInfo(w *bytes.Buffer, s, n, u, l object, uri string) {
	kind := protocol(n)
	label := map[string]string{"vless": "VLESS", "tuic": "TUIC v5", "ss2022": "SS-2022", "snell": "Snell v6"}[kind]
	target := map[string]string{"": "VLESS", "vless": "VLESS", "tuic": "TUIC v5", "socks": "SOCKS5", "shadowsocks": "SS"}[str(l, "type")]
	if n["outbound_type"] == "landing" {
		label += " -> " + target + " 中转"
	} else {
		label += " 直出"
	}
	if kind == "ss2022" && n["block_cn"] == true {
		label += " [禁CN]"
	}
	network := str(n, "protocol")
	if network == "" {
		network = map[string]string{"vless": "tcp", "tuic": "udp", "ss2022": "tcp+udp", "snell": "tcp"}[kind]
	}
	fmt.Fprintf(w, "==============================\n节点: %s\n用户: %s\n类型: %s\n传输协议: %s / 端口: %d\n", n["name"], u["name"], label, strings.ToUpper(network), port(n))
	if n["outbound_type"] == "landing" {
		fmt.Fprintf(w, "落地出口: %s (端口: %d)\n", get(l, "display", "-"), port(l))
	}
	switch kind {
	case "ss2022":
		policy := "已关闭"
		if n["block_cn"] == true {
			policy = "已开启（拒绝 CN 源 IP）"
		}
		fmt.Fprintf(w, "加密方式: %s\nSS-2022 服务端密钥: %s\nSS-2022 用户密钥: %s\nSS-2022 客户端密码: %s:%s\n禁CN直连: %s\n", method, s["ss2022_pass"], u["ss2022_pass"], s["ss2022_pass"], u["ss2022_pass"], policy)
	case "snell":
		fmt.Fprintf(w, "Snell 版本: v6 (mode: default)\nSnell PSK: %s\nSnell UserKey: %s\n", get(n, "psk", s["snell_psk"]), u["snell_userkey"])
	default:
		fmt.Fprintf(w, "UUID: %s\n", u["uuid"])
		if kind == "tuic" {
			fmt.Fprintf(w, "TUIC Password: %s\n", u["tuic_pass"])
		}
	}
	fmt.Fprintln(w, uri)
	fmt.Fprintln(w)
}

// Export returns both files. JSON flow mappings are valid YAML and escape all
// user data. Selected-user exports never contain the server's private key.
func Export(s object, p Paths, selected string) ([]byte, []byte, error) {
	var info, yaml bytes.Buffer
	nodes := records(s, "nodes")
	users := active(s)
	var first object
	for _, u := range users {
		if selected == "" || u["name"] == selected {
			first = u
			break
		}
	}
	if selected != "" && first == nil {
		return nil, nil, fmt.Errorf("用户不存在或已停用")
	}
	label := "用户"
	if selected == "" {
		label = "默认用户"
	}
	fmt.Fprintf(&info, "==============================\nsing-box 节点信息（按用户）\n==============================\n服务器地址: %s (%s)\n%s: %s\nUUID: %s\n", s["server_ip"], get(s, "ip_version", "ipv4"), label, nonempty(str(first, "name")), nonempty(str(first, "uuid")))
	if selected == "" {
		fmt.Fprintf(&info, "REALITY PrivateKey: %s\n", s["private_key"])
	}
	fmt.Fprintf(&info, "REALITY PublicKey: %s\nShortID: %s\nTUIC Password: %s\nSS-2022 User Key: %s\nSnell UserKey: %s\n", s["public_key"], s["short_id"], nonempty(str(first, "tuic_pass")), nonempty(str(first, "ss2022_pass")), nonempty(str(first, "snell_userkey")))
	if selected == "" && str(s, "ss2022_pass") != "" {
		fmt.Fprintf(&info, "SS-2022 Method: %s\nSS-2022 Server Key: %s\n", method, s["ss2022_pass"])
	}
	fmt.Fprintf(&info, "V2Ray API: 127.0.0.1:41453 (仅本机)\n配置文件: %s\n状态文件: %s\n节点信息: %s\nYAML配置: %s\n\n", p.Core, p.State, p.Info, p.YAML)
	if len(nodes) == 0 {
		fmt.Fprintln(&info, "当前还没有节点。输入 sb 后在面板中添加节点。")
	}
	pool := map[string]object{}
	for _, l := range records(s, "landings") {
		pool[str(l, "id")] = l
	}
	yaml.WriteString(header + "proxies:")
	var names []string
	for _, n := range nodes {
		for i, u := range users {
			if selected != "" && u["name"] != selected {
				continue
			}
			name := str(n, "name")
			if i > 0 && selected == "" {
				name += "-" + str(u, "name")
			}
			proxy, uri := link(s, n, u, name)
			nodeInfo(&info, s, n, u, pool[str(n, "landing_id")], uri)
			raw, err := json.Marshal(proxy)
			if err != nil {
				return nil, nil, err
			}
			fmt.Fprintf(&yaml, "\n  - %s", raw)
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		yaml.WriteString(" []")
	}
	yaml.WriteString("\n\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n")
	for _, name := range names {
		q, _ := json.Marshal(name)
		fmt.Fprintf(&yaml, "      - %s\n", q)
	}
	yaml.WriteString("      - DIRECT\n\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,PROXY\n")
	return info.Bytes(), yaml.Bytes(), nil
}
