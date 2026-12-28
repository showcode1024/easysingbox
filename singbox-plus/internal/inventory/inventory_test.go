package inventory

import "testing"

func TestManagedAndInboundsFiltering(t *testing.T) {
	if !Managed("vless-direct") || !Managed("tuic-relay") || !Managed("ss2022-direct") || !Managed("snell-direct") {
		t.Fatal("vless, tuic, ss2022, and snell must be managed")
	}
	if Managed("shadowsocks") {
		t.Fatal("unknown protocol shadowsocks must not be managed")
	}

	state := map[string]any{
		"server_ip":   "2001:db8::1",
		"reality_sni": "reality.example.com",
		"tuic_sni":    "tuic.example.com",
		"public_key":  "pub-key",
		"short_id":    "abcd1234",
		"ss2022_pass": "iE4r2V8mKp1sQ9xLw7tZnA==",
		"snell_psk":   "fe9b60649f5a77ef455895c205f5858d",
		"nodes": []any{
			map[string]any{"type": "vless-direct", "name": "V", "tag": "v1", "port": 20333},
			map[string]any{"type": "tuic-direct", "name": "T", "tag": "t1", "port": 20333},
			map[string]any{"type": "ss2022-direct", "name": "S", "tag": "s1", "port": 20334},
			map[string]any{"type": "snell-direct", "name": "N", "tag": "n1", "port": 20335},
		},
		"users": []any{
			map[string]any{"name": "on", "enabled": true},
			map[string]any{"name": "off", "enabled": false},
			map[string]any{"name": "default"},
		},
	}

	enabled := Enabled(state)
	if len(enabled) != 2 {
		t.Fatalf("Enabled len = %d, want 2", len(enabled))
	}

	inbs, err := Inbounds(state)
	if err != nil {
		t.Fatalf("Inbounds: %v", err)
	}
	if len(inbs) != 4 {
		t.Fatalf("Inbounds len = %d, want 4", len(inbs))
	}
	if inbs[0]["sni"] != "reality.example.com" || inbs[0]["public_key"] != "pub-key" || inbs[0]["skip_cert_verify"] != false {
		t.Fatalf("unexpected vless inbound: %+v", inbs[0])
	}
	if inbs[1]["sni"] != "tuic.example.com" || inbs[1]["public_key"] != "" || inbs[1]["short_id"] != "" || inbs[1]["skip_cert_verify"] != true {
		t.Fatalf("unexpected tuic inbound: %+v", inbs[1])
	}
	if inbs[2]["method"] != "2022-blake3-aes-128-gcm" || inbs[2]["server_key"] != "iE4r2V8mKp1sQ9xLw7tZnA==" {
		t.Fatalf("unexpected ss2022 inbound: %+v", inbs[2])
	}
	if inbs[3]["psk"] != "fe9b60649f5a77ef455895c205f5858d" || inbs[3]["version"] != 6 || inbs[3]["mode"] != "default" {
		t.Fatalf("unexpected snell inbound: %+v", inbs[3])
	}

	if _, err := Inbounds(map[string]any{}); err == nil {
		t.Fatal("expected error for missing nodes")
	}
	if _, err := Inbounds(map[string]any{"nodes": []any{map[string]any{"type": "vless", "name": "bad", "tag": "t", "port": 70000}}}); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
}
