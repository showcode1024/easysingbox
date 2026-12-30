// Package subscription renders the same proxy and URI for local and managed exports.
package subscription

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/model"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
)

func yamlQuote(text string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(text)
	return strings.TrimSuffix(buf.String(), "\n")
}

// FormatClashProxy renders one proxy entry as readable block-style YAML
// matching the pre-refactor output while escaping all string values safely.
func FormatClashProxy(proxy map[string]any) string {
	str := func(k string) string { v, _ := proxy[k].(string); return v }
	port, _ := proxy["port"].(int)
	var b strings.Builder
	fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(str("name")))
	fmt.Fprintf(&b, "    type: %s\n", str("type"))
	fmt.Fprintf(&b, "    server: %s\n", yamlQuote(str("server")))
	fmt.Fprintf(&b, "    port: %d\n", port)
	switch str("type") {
	case "vless":
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(str("uuid")))
		fmt.Fprintf(&b, "    network: %s\n", str("network"))
		fmt.Fprintf(&b, "    udp: %t\n", proxy["udp"] == true)
		fmt.Fprintf(&b, "    tls: %t\n", proxy["tls"] == true)
		fmt.Fprintf(&b, "    flow: %s\n", str("flow"))
		fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(str("servername")))
		fmt.Fprintf(&b, "    client-fingerprint: %s\n", str("client-fingerprint"))
		ro, _ := proxy["reality-opts"].(map[string]any)
		pbk, _ := ro["public-key"].(string)
		sid, _ := ro["short-id"].(string)
		fmt.Fprintf(&b, "    reality-opts:\n")
		fmt.Fprintf(&b, "      public-key: %s\n", yamlQuote(pbk))
		fmt.Fprintf(&b, "      short-id: %s", yamlQuote(sid))
	case "tuic":
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(str("uuid")))
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(str("password")))
		b.WriteString("    alpn:\n")
		if alpn, ok := proxy["alpn"].([]string); ok {
			for _, item := range alpn {
				fmt.Fprintf(&b, "      - %s\n", item)
			}
		}
		fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(str("sni")))
		fmt.Fprintf(&b, "    skip-cert-verify: %t\n", proxy["skip-cert-verify"] == true)
		fmt.Fprintf(&b, "    congestion-controller: %s\n", str("congestion-controller"))
		fmt.Fprintf(&b, "    udp-relay-mode: %s", str("udp-relay-mode"))
	case "ss":
		fmt.Fprintf(&b, "    cipher: %s\n", yamlQuote(str("cipher")))
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(str("password")))
		fmt.Fprintf(&b, "    udp: %t", proxy["udp"] == true)
	case "snell":
		version, _ := proxy["version"].(int)
		fmt.Fprintf(&b, "    psk: %s\n", yamlQuote(str("psk")))
		fmt.Fprintf(&b, "    userkey: %s\n", yamlQuote(str("userkey")))
		fmt.Fprintf(&b, "    version: %d\n", version)
		fmt.Fprintf(&b, "    mode: %s\n", str("mode"))
		fmt.Fprintf(&b, "    udp: %t\n", proxy["udp"] == true)
		fmt.Fprintf(&b, "    reuse: %t", proxy["reuse"] == true)
	}
	return b.String()
}

func encode(text string) string { return strings.ReplaceAll(url.QueryEscape(text), "+", "%20") }

// Build allows local exports to keep their user-qualified URI labels.
func Build(ib model.InboundInfo, u model.InventoryUser, name, fragment string) (map[string]any, string) {
	kind := schema.Protocol(ib.Type)
	server := strings.Trim(ib.Server, "[]")
	host := net.JoinHostPort(server, strconv.Itoa(ib.Port))
	uid, pass := u.UUID, u.TUICPass
	proxy := map[string]any{"name": name, "type": kind, "server": server, "port": ib.Port}
	var uri string
	switch kind {
	case "vless":
		proxy["uuid"] = uid
		proxy["network"] = "tcp"
		proxy["udp"] = true
		proxy["tls"] = true
		proxy["flow"] = "xtls-rprx-vision"
		proxy["servername"] = ib.SNI
		proxy["client-fingerprint"] = "chrome"
		proxy["reality-opts"] = map[string]any{"public-key": ib.PublicKey, "short-id": ib.ShortID}
		uri = fmt.Sprintf("vless://%s@%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none", encode(uid), host, encode(ib.SNI), encode(ib.PublicKey), encode(ib.ShortID))
	case "tuic":
		if ib.TUICPass != "" {
			pass = ib.TUICPass
		}
		proxy["uuid"] = uid
		proxy["password"] = pass
		proxy["alpn"] = []string{"h3"}
		proxy["sni"] = ib.SNI
		proxy["skip-cert-verify"] = ib.SkipCertVerify
		insecure := "0"
		if ib.SkipCertVerify {
			insecure = "1"
		}
		proxy["congestion-controller"] = "bbr"
		proxy["udp-relay-mode"] = "native"
		uri = fmt.Sprintf("tuic://%s:%s@%s?congestion_control=bbr&alpn=h3&sni=%s&allow_insecure=%s", encode(uid), encode(pass), host, encode(ib.SNI), insecure)
	case "ss2022":
		method := paths.SS2022Method
		combined := ib.ServerKey + ":" + u.SS2022Pass
		proxy["type"] = "ss"
		proxy["cipher"] = method
		proxy["password"] = combined
		proxy["udp"] = true
		uri = "ss://" + method + ":" + encode(combined) + "@" + host
	case "snell":
		proxy["psk"] = ib.PSK
		proxy["userkey"] = u.SnellUserKey
		proxy["version"] = paths.SnellVersion
		proxy["mode"] = paths.SnellMode
		proxy["udp"] = true
		proxy["reuse"] = true
		uri = fmt.Sprintf("snell://%s@%s?version=%d&reuse=true&mode=%s&userkey=%s", encode(ib.PSK), host, paths.SnellVersion, paths.SnellMode, encode(u.SnellUserKey))
	}
	return proxy, uri + "#" + encode(fragment)
}
