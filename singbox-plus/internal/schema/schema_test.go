package schema

import (
	"encoding/json"
	"testing"
)

func TestValidateHost(t *testing.T) {
	valid := []string{"example.com", "sub-1.example.org", "203.0.113.1", "2001:db8::1", "localhost"}
	for _, h := range valid {
		if err := ValidateHost(h); err != nil {
			t.Errorf("expected %q valid, got %v", h, err)
		}
	}
	invalid := []string{"", "999.999.999.999", "1.2.3.4.5", "bad host", "a_b.example.com", "a..b.com", "host/path", ":::1"}
	for _, h := range invalid {
		if err := ValidateHost(h); err == nil {
			t.Errorf("expected %q invalid", h)
		}
	}
}

func TestParsePort(t *testing.T) {
	for _, v := range []any{443, int64(20001), float64(8443), json.Number("65535"), "10000"} {
		if _, err := ParsePort(v); err != nil {
			t.Errorf("expected port %v valid, got %v", v, err)
		}
	}
	for _, v := range []any{0, 65536, -1, 443.5, "0443", "abc", json.Number("1e5"), nil} {
		if _, err := ParsePort(v); err == nil {
			t.Errorf("expected port %v invalid", v)
		}
	}
}

func TestIsUserEnabled(t *testing.T) {
	if !IsUserEnabled(map[string]any{}) {
		t.Error("missing enabled should default true")
	}
	if !IsUserEnabled(map[string]any{"enabled": true}) {
		t.Error("enabled=true should be true")
	}
	if IsUserEnabled(map[string]any{"enabled": false}) {
		t.Error("enabled=false should be false")
	}
	if IsUserEnabled(map[string]any{"enabled": "false"}) {
		t.Error("non-bool enabled should not evaluate true")
	}
}
