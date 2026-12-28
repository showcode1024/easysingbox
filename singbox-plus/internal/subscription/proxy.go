// Package subscription renders the same proxy and URI for local and managed exports.
package subscription

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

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
