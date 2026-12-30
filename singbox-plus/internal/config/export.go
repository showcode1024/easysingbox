package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/model"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/subscription"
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

func nonempty(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func link(s, n, u object, name string) (object, string) {
	ib := model.InboundInfo{
		Type: protocol(n), Server: str(s, "server_ip"), Port: port(n),
		SNI: schema.NodeSNI(s, n), PublicKey: schema.NodeRealityPublicKey(s, n), ShortID: schema.NodeRealityShortID(s, n),
		ServerKey: schema.NodeServerKey(s, n), PSK: str(n, "psk"),
	}
	if ib.Type == "tuic" {
		ib.SkipCertVerify = true
		ib.TUICPass = str(n, "tuic_pass")
	}
	if ib.PSK == "" {
		ib.PSK = str(s, "snell_psk")
	}
	user := model.InventoryUser{UUID: str(u, "uuid"), TUICPass: str(u, "tuic_pass"), SS2022Pass: str(u, "ss2022_pass"), SnellUserKey: str(u, "snell_userkey")}
	return subscription.Build(ib, user, name, str(n, "name")+"-"+str(u, "name"))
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
		key := schema.NodeServerKey(s, n)
		fmt.Fprintf(w, "加密方式: %s\nSS-2022 服务端密钥: %s\nSS-2022 用户密钥: %s\nSS-2022 客户端密码: %s:%s\n禁CN直连: %s\n", method, key, u["ss2022_pass"], key, u["ss2022_pass"], policy)
	case "snell":
		fmt.Fprintf(w, "Snell 版本: v6 (mode: default)\nSnell PSK: %s\nSnell UserKey: %s\n", get(n, "psk", s["snell_psk"]), u["snell_userkey"])
	default:
		fmt.Fprintf(w, "UUID: %s\n", u["uuid"])
		if kind == "vless" && (str(n, "public_key") != "" || str(n, "short_id") != "") {
			fmt.Fprintf(w, "REALITY PublicKey: %s\nShortID: %s\n", schema.NodeRealityPublicKey(s, n), schema.NodeRealityShortID(s, n))
		}
		if kind == "tuic" {
			fmt.Fprintf(w, "TUIC Password: %s\n", schema.NodeTUICPass(n, str(u, "tuic_pass")))
		}
	}
	fmt.Fprintln(w, uri)
	fmt.Fprintln(w)
}

// Export returns both files. Proxies are emitted as readable block-style YAML
// with JSON-quoted string scalars. Selected-user exports never contain the
// server's private key.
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
		fmt.Fprintf(&info, "SS-2022 Method: %s\nSS-2022 Default Server Key: %s\n", method, s["ss2022_pass"])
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
		if protocol(n) == "forward" {
			if selected == "" {
				fmt.Fprintf(&info, "==============================\n节点: %s\n类型: 端口转发\n监听端口: %d\n目标地址: %s:%d\n\n",
					n["name"], port(n), n["target"], targetPort(n))
			}
			continue
		}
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
			fmt.Fprintf(&yaml, "\n%s", subscription.FormatClashProxy(proxy))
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
