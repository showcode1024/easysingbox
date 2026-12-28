package config

import (
	"strings"
	"testing"
)

func TestExportIsolatesPerUserSecretsAndEncodesURIs(t *testing.T) {
	s := loadRuntimeFixture(t)
	s["management"] = object{"mode": "managed", "node_id": "n_00000000000000000000000000000000", "revision": 1}
	p := testPaths(t)

	info, yaml, err := Export(s, p, "myself")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	infoStr := string(info)
	yamlStr := string(yaml)
	if strings.Contains(infoStr, "REALITY PrivateKey:") || strings.Contains(infoStr, "SS-2022 Server Key:") {
		t.Fatalf("user export leaked server header secrets:\n%s", infoStr)
	}
	if strings.Contains(infoStr, "alice_snell_key_01") || strings.Contains(yamlStr, "AQEBAQEBAQEBAQEBAQEBAQ==") {
		t.Fatalf("myself export leaked alice's keys:\n%s\n%s", infoStr, yamlStr)
	}
	if !strings.Contains(infoStr, "TKNvIY1ASXkj1%2BpGGEDCJg%3D%3D") || !strings.Contains(infoStr, "userkey=5e5f889d423e4eb4507717a5e0d4face") {
		t.Fatalf("myself export missing encoded ss2022/snell URIs:\n%s", infoStr)
	}
}

func TestExportEncodesSpecialCharsInVLESSAndTUICURIs(t *testing.T) {
	s := loadRuntimeFixture(t)
	s["users"] = []any{
		object{"name": "alice", "uuid": "550e8400-e29b-41d4-a716-446655440000", "tuic_pass": "p@ss:w/rd?a&b#c", "ss2022_pass": "TKNvIY1ASXkj1+pGGEDCJg==", "snell_userkey": "alice_snell_key_01"},
	}
	s["tuic_sni"] = "example.org"
	p := testPaths(t)
	info, _, err := Export(s, p, "alice")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if !strings.Contains(string(info), "p%40ss%3Aw%2Frd%3Fa%26b%23c") {
		t.Fatalf("TUIC password was not URL-encoded in URI:\n%s", string(info))
	}
}

func TestRenderRejectsDuplicateAndReservedTags(t *testing.T) {
	p := testPaths(t)

	dup := loadRuntimeFixture(t)
	nodes := records(dup, "nodes")
	nodes[1]["tag"] = nodes[0]["tag"]
	if _, err := Render(dup, p); err == nil {
		t.Fatal("expected duplicate node tag to fail")
	}

	reserved := loadRuntimeFixture(t)
	records(reserved, "nodes")[0]["tag"] = "failover-abc"
	if _, err := Render(reserved, p); err == nil {
		t.Fatal("expected reserved failover- prefix tag to fail")
	}

	rs := loadRuntimeFixture(t)
	records(rs, "routing_rule_sets")[0]["tag"] = "geoip-cn"
	if _, err := Render(rs, p); err == nil {
		t.Fatal("expected geoip-cn rule set tag conflict to fail")
	}
}
