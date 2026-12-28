package subscription

import (
	"strings"
	"testing"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
)

func TestSharedExport(t *testing.T) {
	u := model.InventoryUser{UUID: "id", TUICPass: "a+ b@", SS2022Pass: "x+y=", SnellUserKey: "one/two"}
	for _, tc := range []struct{ kind, proxy, uri string }{
		{"vless-direct", "vless", "sni=example.org"},
		{"tuic-relay", "tuic", "a%2B%20b%40@"},
		{"ss2022-direct", "ss", "server%3Ax%2By%3D@"},
		{"snell-relay", "snell", "userkey=one%2Ftwo"},
	} {
		ib := model.InboundInfo{Type: tc.kind, Server: "[2001:db8::1]", Port: 443, ServerKey: "server", PSK: "psk", SNI: "example.org"}
		proxy, uri := Build(ib, u, "node", "node A+B")
		if proxy["type"] != tc.proxy || proxy["server"] != "2001:db8::1" || !strings.Contains(uri, tc.uri) || !strings.Contains(uri, "@[2001:db8::1]:443") || !strings.HasSuffix(uri, "#node%20A%2BB") {
			t.Errorf("%s: %v %q", tc.kind, proxy, uri)
		}
		if tc.proxy == "tuic" && (proxy["skip-cert-verify"] != false || !strings.Contains(uri, "allow_insecure=0")) {
			t.Error("TUIC certificate policy changed")
		}
		block := FormatClashProxy(proxy)
		if !strings.HasPrefix(block, "  - name: \"node\"\n    type: "+tc.proxy+"\n") || strings.Contains(block, "\n  - {") {
			t.Errorf("%s: expected block-style YAML, got:\n%s", tc.kind, block)
		}
		if tc.proxy == "tuic" && !strings.Contains(block, "    alpn:\n      - h3\n") {
			t.Errorf("tuic: missing block alpn:\n%s", block)
		}
		if tc.proxy == "vless" && !strings.Contains(block, "    reality-opts:\n      public-key: \"\"\n      short-id: \"\"") {
			t.Errorf("vless: missing block reality-opts:\n%s", block)
		}
	}
}
