package config

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/inventory"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/v2stats"
)

func newTestStateOps(t *testing.T) (StateOps, *fakeService) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("TEST_ROOT", root)
	p := Layout(root, filepath.Join(root, "etc", "sing-box", "sb.json"))
	for _, dir := range []string{filepath.Dir(p.Core), p.Data, filepath.Dir(p.Info)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &fakeService{}
	ops := StateOps{
		StatePath: p.State,
		LockFn:    func(context.Context) (func(), error) { return func() {}, nil },
		NewMgr: func(statePath string) Manager {
			return Manager{Paths: Layout(root, statePath), Service: svc}
		},
	}
	return ops, svc
}

func TestStateOpsCRUDPortConflictsManagedGuardAndSetIP(t *testing.T) {
	ctx := context.Background()
	ops, svc := newTestStateOps(t)

	// Init with defaults.
	if _, err := ops.Init(ctx, InitOptions{
		Defaults: true, ServerIP: "203.0.113.10", IPVersion: "ipv4",
		Country: "JP", Flag: "JP", Loc: "Tokyo",
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := ops.Validate(); err != nil {
		t.Fatalf("Validate after Init: %v", err)
	}

	// Add landing and node.
	land, err := ops.LandingAdd(ctx, []byte(`{"type":"socks","server":"198.51.100.2","port":1080}`), "Exit1")
	if err != nil {
		t.Fatalf("LandingAdd: %v", err)
	}
	lid := str(land, "id")
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "vless", Port: 20001, Landing: lid}); err != nil {
		t.Fatalf("NodeAdd vless: %v", err)
	}
	if svc.starts != 1 {
		t.Fatalf("expected restart after NodeAdd, starts=%d", svc.starts)
	}

	// Port conflict rules: TUIC (UDP) allowed on same port as VLESS (TCP); SS-2022 (TCP+UDP) rejected.
	if err := ops.CheckPort(20001, "udp", ""); err != nil {
		t.Fatalf("TUIC UDP should coexist with VLESS TCP: %v", err)
	}
	if err := ops.CheckPort(20001, "tcp+udp", ""); err == nil {
		t.Fatal("SS-2022 must conflict with VLESS TCP on same port")
	}
	if err := ops.CheckPort(41453, "tcp", ""); err == nil {
		t.Fatal("reserved V2Ray API port must be rejected")
	}
	nextPort, err := ops.NextPort(20001, "tcp")
	if err != nil || nextPort != 20002 {
		t.Fatalf("NextPort = %d, %v; want 20002", nextPort, err)
	}

	// Deleting referenced landing must be rejected.
	if err := ops.LandingDel(ctx, 1); err == nil {
		t.Fatal("expected error deleting referenced landing")
	}

	// Edit node to direct, then landing delete succeeds.
	for _, invalid := range []NodeEditOptions{{Index: 1, Outbound: "2", Port: 21000}, {Index: 1, Port: -1}} {
		if err := ops.NodeEdit(ctx, invalid); err == nil {
			t.Fatalf("accepted invalid edit: %+v", invalid)
		}
	}
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 1, Outbound: "direct"}); err != nil {
		t.Fatalf("NodeEdit direct: %v", err)
	}
	if st, err := ops.read(); err != nil || records(st, "nodes")[0]["tag"] != "vless-direct-20001" || records(st, "nodes")[0]["name"] != "JPTokyo-vless" {
		t.Fatal("node tag or name still indicates relay mode")
	}
	if err := ops.LandingDel(ctx, 1); err != nil {
		t.Fatalf("LandingDel after unlink: %v", err)
	}

	// Domains and rule-sets.
	if _, err := ops.DomainAdd(ctx, "block", []string{"Ads.Example.com", "https://tracker.test/path"}); err != nil {
		t.Fatalf("DomainAdd block: %v", err)
	}
	if _, err := ops.DomainAdd(ctx, "direct", []string{"ads.example.com"}); err != nil {
		t.Fatalf("DomainAdd direct: %v", err)
	}
	if err := ops.DomainDel(ctx, "block", false, []int{1}); err != nil {
		t.Fatalf("DomainDel: %v", err)
	}
	if err := ops.RuleAdd(ctx, RuleAddOptions{Name: "custom", URL: "https://example.org/r.srs", Action: "block", Format: "binary", Interval: "6h"}); err != nil {
		t.Fatalf("RuleAdd: %v", err)
	}
	if err := ops.RuleDel(ctx, 1); err != nil {
		t.Fatalf("RuleDel: %v", err)
	}

	// Standalone user CRUD.
	if _, err := ops.UserAdd(ctx, UserInput{Name: "alice"}); err != nil {
		t.Fatalf("UserAdd: %v", err)
	}
	if err := ops.UserEdit(ctx, 2, UserInput{Name: "alice2", Reset: true}); err != nil {
		t.Fatalf("UserEdit: %v", err)
	}
	if err := ops.UserDel(ctx, 2); err != nil {
		t.Fatalf("UserDel: %v", err)
	}

	// SetIP must NOT restart sing-box.
	if err := ops.SetIP(ctx, "ddns.example.org", "ipv4", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if st, err := ops.read(); err != nil || st["country_code"] != "JP" || st["loc"] != "Tokyo" || st["flag"] != "JP" {
		t.Fatalf("lost location metadata: %v", err)
	}
	startsBefore := svc.starts
	if err := ops.SetIP(ctx, "198.51.100.99", "ipv4", "SG", "SG", "Singapore"); err != nil {
		t.Fatalf("SetIP: %v", err)
	}
	if svc.starts != startsBefore {
		t.Fatalf("SetIP must not restart core: before=%d after=%d", startsBefore, svc.starts)
	}
	infoBytes, _ := os.ReadFile(Layout(os.Getenv("TEST_ROOT"), ops.StatePath).Info)
	if !strings.Contains(string(infoBytes), "198.51.100.99") {
		t.Fatal("SetIP did not refresh info export")
	}

	// Managed mode must block user CRUD.
	st, _ := ops.read()
	st["management"] = object{"mode": "managed", "node_id": "n_11111111111111111111111111111111", "revision": 1}
	records(st, "users")[0]["id"] = "u_11111111111111111111111111111111"
	b, _ := json.Marshal(st)
	_ = os.WriteFile(ops.StatePath, b, 0o600)
	if _, err := ops.UserAdd(ctx, UserInput{Name: "blocked"}); err == nil {
		t.Fatal("UserAdd must fail in managed mode")
	}
	if err := ops.UserEdit(ctx, 1, UserInput{Name: "blocked"}); err == nil {
		t.Fatal("UserEdit must fail in managed mode")
	}
	if err := ops.UserDel(ctx, 1); err == nil {
		t.Fatal("UserDel must fail in managed mode")
	}

	// Snell nodes without --psk must receive distinct random PSKs (not global snell_psk).
	snell1, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "snell", Port: 20004})
	if err != nil {
		t.Fatalf("NodeAdd snell1: %v", err)
	}
	snell2, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "snell", Port: 20005})
	if err != nil {
		t.Fatalf("NodeAdd snell2: %v", err)
	}
	stAfterSnell, _ := ops.read()
	if str(snell1, "psk") == "" || str(snell1, "psk") == str(stAfterSnell, "snell_psk") || str(snell1, "psk") == str(snell2, "psk") {
		t.Fatalf("expected unique per-node Snell PSKs, got psk1=%q psk2=%q global=%q", str(snell1, "psk"), str(snell2, "psk"), str(stAfterSnell, "snell_psk"))
	}

	// Non-SS-2022 node must reject BlockCN mutation.
	blockCN := true
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 1, BlockCN: &blockCN}); err == nil {
		t.Fatal("expected NodeEdit to reject BlockCN on non-ss2022 node")
	}

	// NextPort must wrap around to MinNodePort when start=65535 is taken.
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "vless", Port: 65535}); err != nil {
		t.Fatalf("NodeAdd 65535: %v", err)
	}
	wrapped, err := ops.NextPort(65535, "tcp")
	if err != nil || wrapped != 10000 {
		t.Fatalf("NextPort wrap = %d, %v; want 10000", wrapped, err)
	}

	// Table formatting sanity checks.
	if !strings.Contains(FormatNodesTable(st), "vless") || !strings.Contains(FormatUsersTable(st), "myself") {
		t.Fatal("unexpected table output")
	}
	if err := ops.NodeDel(ctx, []int{1}); err != nil {
		t.Fatalf("NodeDel: %v", err)
	}
}

func TestNodeAddBatchAppliesOnce(t *testing.T) {
	ctx := context.Background()
	ops, svc := newTestStateOps(t)
	if _, err := ops.Init(ctx, InitOptions{Defaults: true, ServerIP: "example.org"}); err != nil {
		t.Fatal(err)
	}
	batch := []NodeAddOptions{
		{Type: "vless", Port: 20001}, {Type: "tuic", Port: 20001},
		{Type: "ss2022", Port: 20002}, {Type: "snell", Port: 20002},
	}
	if _, err := ops.NodeAddBatch(ctx, batch); err == nil {
		t.Fatal("accepted conflicting ports")
	}
	if st, err := ops.read(); err != nil || len(records(st, "nodes")) != 0 || svc.checks != 0 || svc.starts != 0 {
		t.Fatal("invalid batch partially applied")
	}
	batch[3].Port = 20003
	if _, err := ops.NodeAddBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if st, err := ops.read(); err != nil || len(records(st, "nodes")) != 4 || svc.checks != 1 || svc.starts != 1 {
		t.Fatalf("expected four nodes applied once, checks=%d starts=%d", svc.checks, svc.starts)
	}
}

func TestTrafficTable(t *testing.T) {
	st := object{"users": []any{object{"stats_key": "u_123", "name": "alice"}}, "nodes": []any{object{"tag": "v1", "name": "入口一"}}}
	got := FormatTrafficTable(st, []v2stats.Stat{
		{Name: "user>>>u_123>>>traffic>>>uplink", Value: 1024},
		{Name: "user>>>u_123>>>traffic>>>downlink", Value: 2048},
		{Name: "inbound>>>v1>>>traffic>>>downlink", Value: 1048576},
		{Name: "outbound>>>direct>>>traffic>>>uplink", Value: 123},
	})
	for _, label := range []string{"alice", "入口一", "direct", "3.00 KiB", "1.00 MiB", "123 B"} {
		if !strings.Contains(got, label) || strings.Contains(got, "u_123") {
			t.Fatalf("bad table: %s", got)
		}
	}
}

func TestFailoverStatusInTableAndInventory(t *testing.T) {
	t.Setenv("TEST_ROOT", t.TempDir())
	if err := os.MkdirAll(filepath.Dir(paths.FailoverStatus()), 0700); err != nil {
		t.Fatal(err)
	}
	st := object{"nodes": []any{object{"type": "vless-relay", "name": "A", "port": 10000, "tag": "v1", "outbound_type": "landing", "landing_id": "a", "backup_landing_id": "b"}}}
	now := time.Now().Unix()
	for _, tc := range []struct {
		at          int64
		extra, want string
	}{
		{now, "", "当前选中备"},
		{now - 45, "", "当前选中备"},
		{now + 2, "", "当前选中备"},
		{now, `,"all_down":true`, "主备均不可用"},
		{now - 90, "", "探测已过期"},
	} {
		raw := fmt.Sprintf(`{"checked_at":%d,"groups":[{"tag":"failover-v1","primary":"out-a","backup":"out-b","selected":"out-b"%s}]}`, tc.at, tc.extra)
		if err := os.WriteFile(paths.FailoverStatus(), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		ibs, err := inventory.Inbounds(st)
		if err != nil || len(ibs) != 1 || !strings.Contains(ibs[0].Failover, tc.want) || !strings.Contains(FormatNodesTable(st), tc.want) {
			t.Fatalf("status: %+v %v", ibs, err)
		}
	}
}

func TestNodeEditNames(t *testing.T) {
	ctx := context.Background()
	ops, _ := newTestStateOps(t)
	if _, err := ops.Init(ctx, InitOptions{Defaults: true, ServerIP: "example.org"}); err != nil {
		t.Fatal(err)
	}
	land, err := ops.LandingAdd(ctx, []byte(`{"type":"socks","server":"198.51.100.2","port":1080}`), "Exit")
	if err != nil {
		t.Fatal(err)
	}
	lid := str(land, "id")
	if _, err := ops.NodeAddBatch(ctx, []NodeAddOptions{
		{Type: "vless", Port: 20001}, {Type: "vless", Port: 20002, Landing: lid},
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vless-relay", "bad\nname", strings.Repeat("长", 161)} {
		if ops.NodeEdit(ctx, NodeEditOptions{Index: 1, Name: name}) == nil {
			t.Fatalf("accepted name %q", name)
		}
	}
	for _, tc := range []struct {
		edit NodeEditOptions
		want string
	}{
		{NodeEditOptions{Index: 1, Landing: lid}, "vless-relay-2"},
		{NodeEditOptions{Index: 1, Outbound: "direct"}, "vless"},
		{NodeEditOptions{Index: 1, Name: "vless-3"}, "vless-3"},
		{NodeEditOptions{Index: 1, Landing: lid}, "vless-3"},
		{NodeEditOptions{Index: 1, Name: "日本游戏专线", Outbound: "direct"}, "日本游戏专线"},
	} {
		if err := ops.NodeEdit(ctx, tc.edit); err != nil {
			t.Fatal(err)
		}
		st, err := ops.read()
		if err != nil || records(st, "nodes")[0]["name"] != tc.want {
			t.Fatalf("expected name %s, err=%v", tc.want, err)
		}
	}
}

func TestNodeEditIsolatedOverrides(t *testing.T) {
	ctx := context.Background()
	ops, _ := newTestStateOps(t)
	if _, err := ops.Init(ctx, InitOptions{Defaults: true, ServerIP: "example.org"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ops.NodeAddBatch(ctx, []NodeAddOptions{
		{Type: "vless", Port: 20001}, {Type: "vless", Port: 20002},
		{Type: "tuic", Port: 20003}, {Type: "tuic", Port: 20004},
		{Type: "ss2022", Port: 20005}, {Type: "ss2022", Port: 20006},
	}); err != nil {
		t.Fatal(err)
	}
	const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
	for _, edit := range []NodeEditOptions{
		{Index: 1, SNI: "v.example.org", Port: 20101},
		{Index: 3, SNI: "t.example.org"},
		{Index: 5, SS2022Key: key},
	} {
		if err := ops.NodeEdit(ctx, edit); err != nil {
			t.Fatal(err)
		}
	}
	st, err := ops.read()
	if err != nil {
		t.Fatal(err)
	}
	if st["reality_sni"] != defaultSNI || st["tuic_sni"] != defaultSNI || st["ss2022_pass"] != paths.DefaultSS2022Pass {
		t.Fatal("node edit changed defaults")
	}
	adv, err := inventory.Inbounds(st)
	if err != nil || len(adv) != 6 {
		t.Fatalf("inventory: %v", err)
	}
	p := ops.manager().Paths
	core, err := os.ReadFile(p.Core)
	if err != nil {
		t.Fatal(err)
	}
	var config object
	if err := json.Unmarshal(core, &config); err != nil {
		t.Fatal(err)
	}
	in := records(config, "inbounds")
	if adv[0].Tag != "vless-direct-20101" || in[0]["tag"] != adv[0].Tag || strings.Contains(string(core), "vless-direct-20001") {
		t.Fatal("stale inbound tag after port edit")
	}
	for i, want := range []string{"v.example.org", defaultSNI, "t.example.org", defaultSNI} {
		tls := in[i]["tls"].(object)
		if adv[i].SNI != want || tls["server_name"] != want || (i < 2 && tls["reality"].(object)["handshake"].(object)["server"] != want) {
			t.Fatalf("wrong SNI on inbound %d", i)
		}
	}
	for i, want := range []string{key, paths.DefaultSS2022Pass} {
		if adv[i+4].ServerKey != want || in[i+4]["password"] != want {
			t.Fatalf("wrong server key on inbound %d", i+4)
		}
	}
	info, yaml, err := Export(st, p, "myself")
	for _, want := range []string{"v.example.org", "t.example.org", defaultSNI, key, paths.DefaultSS2022Pass} {
		if err != nil || !strings.Contains(string(info), want) || !strings.Contains(string(yaml), want) {
			t.Fatalf("incorrect local export: %v", err)
		}
	}
	raw, err := os.ReadFile(p.Cert)
	block, _ := pem.Decode(raw)
	if err != nil || block == nil {
		t.Fatalf("missing TUIC certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname("t.example.org") != nil || cert.VerifyHostname(defaultSNI) != nil {
		t.Fatal("TUIC certificate must cover both listeners")
	}
}

func TestStateRecoveryBeforeRead(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"node", "landing", "init"} {
		t.Run(action, func(t *testing.T) {
			ops, _ := newTestStateOps(t)
			st, err := ops.Init(ctx, InitOptions{ServerIP: "203.0.113.1"})
			if err != nil {
				t.Fatal(err)
			}
			if err := ops.manager().backup(false); err != nil {
				t.Fatal(err)
			}
			st["server_ip"] = "203.0.113.2"
			if err := ops.savePlain(st); err != nil {
				t.Fatal(err)
			}
			switch action {
			case "node":
				_, err = ops.NodeAdd(ctx, NodeAddOptions{Type: "vless", Port: 20001})
			case "landing":
				_, err = ops.LandingAdd(ctx, []byte(`{"type":"socks","server":"198.51.100.2","port":1080}`), "")
			case "init":
				if _, e := ops.Init(ctx, InitOptions{}); e == nil {
					t.Fatal("overwrote recovered state")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := ops.read()
			if err != nil || got["server_ip"] != "203.0.113.1" {
				t.Fatalf("recovered IP = %v, error = %v", got["server_ip"], err)
			}
		})
	}
}

func TestInitPresetCredentials(t *testing.T) {
	ops, _ := newTestStateOps(t)
	st, err := ops.Init(context.Background(), InitOptions{Defaults: true, ServerIP: "example.org"})
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"uuid": defaultUUID, "private_key": defaultPrivateKey, "public_key": defaultPublicKey,
		"short_id": defaultShortID, "tuic_pass": defaultTUICPass,
		"ss2022_pass": paths.DefaultSS2022Pass, "snell_psk": paths.DefaultSnellPSK,
	} {
		if st[key] != want {
			t.Errorf("unexpected preset for %s", key)
		}
	}
	u := records(st, "users")[0]
	if u["uuid"] != defaultUUID || u["tuic_pass"] != defaultTUICPass || u["ss2022_pass"] != paths.DefaultUserSS2022Pass || u["snell_userkey"] != paths.DefaultUserSnellUserKey {
		t.Error("unexpected preset credentials for initial user")
	}
}

func TestInitRandomCredentials(t *testing.T) {
	init := func() object {
		ops, _ := newTestStateOps(t)
		st, err := ops.Init(context.Background(), InitOptions{ServerIP: "example.org"})
		if err != nil {
			t.Fatal(err)
		}
		if err = ops.Validate(); err != nil {
			t.Fatal(err)
		}
		return st
	}
	a, b := init(), init()
	for _, k := range []string{"uuid", "private_key", "public_key", "short_id", "tuic_pass", "ss2022_pass", "snell_psk", "failover_secret"} {
		if a[k] == b[k] {
			t.Errorf("reused %s", k)
		}
	}
}

func TestStateSamplesOnlyBeforeRestart(t *testing.T) {
	ops, svc := newTestStateOps(t)
	ctx := context.Background()
	mgr := ops.NewMgr
	calls := 0
	ops.NewMgr = func(path string) Manager {
		m := mgr(path)
		m.Sample = func(context.Context) error {
			calls++
			if svc.starts != 1 {
				t.Errorf("sample after %d starts", svc.starts)
			}
			return nil
		}
		return m
	}
	if _, err := ops.Init(ctx, InitOptions{ServerIP: "example.org"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "vless", Port: 20001}); err != nil {
		t.Fatal(err)
	}
	if err := ops.SetIP(ctx, "203.0.113.10", "ipv4", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ops.DomainAdd(ctx, "block", []string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || svc.starts != 2 {
		t.Fatalf("samples=%d restarts=%d", calls, svc.starts)
	}
}

func TestLandingEditRenameOnly(t *testing.T) {
	ctx := context.Background()
	ops, svc := newTestStateOps(t)
	if _, err := ops.Init(ctx, InitOptions{Defaults: true, ServerIP: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	land, err := ops.LandingAdd(ctx, []byte(`{"type":"socks","server":"198.51.100.2","port":1080,"username":"u1","password":"p1"}`), "Old Exit")
	if err != nil {
		t.Fatal(err)
	}
	lid := str(land, "id")
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "vless", Port: 20001, Landing: lid}); err != nil {
		t.Fatal(err)
	}
	startsBefore := svc.starts

	for _, bad := range []string{"", "   ", "bad\nname", "bad\x00name", strings.Repeat("长", 161)} {
		if err := ops.LandingEdit(ctx, 1, nil, bad); err == nil {
			t.Fatalf("accepted invalid rename-only display %q", bad)
		}
	}
	if err := ops.LandingEdit(ctx, 2, nil, "OutOfRange"); err == nil {
		t.Fatal("accepted out-of-range landing index")
	}

	if err := ops.LandingEdit(ctx, 1, []byte("  \n\t "), "  HK Exit  "); err != nil {
		t.Fatalf("rename-only LandingEdit: %v", err)
	}
	if svc.starts != startsBefore {
		t.Fatalf("rename-only LandingEdit must not restart core: before=%d after=%d", startsBefore, svc.starts)
	}
	st, err := ops.read()
	if err != nil {
		t.Fatal(err)
	}
	got := records(st, "landings")[0]
	if str(got, "display") != "HK Exit" || str(got, "id") != lid || str(got, "type") != "socks" ||
		str(got, "server") != "198.51.100.2" || port(got) != 1080 || str(got, "username") != "u1" || str(got, "password") != "p1" {
		t.Fatalf("rename-only edit altered landing fields: %+v", got)
	}

	// Non-empty JSON edit on a referenced landing still restarts core and updates payload.
	if err := ops.LandingEdit(ctx, 1, []byte(`{"type":"socks","server":"198.51.100.3","port":1081}`), ""); err != nil {
		t.Fatalf("full LandingEdit: %v", err)
	}
	if svc.starts != startsBefore+1 {
		t.Fatalf("full LandingEdit on referenced landing should restart core: before=%d after=%d", startsBefore, svc.starts)
	}
	st, err = ops.read()
	if err != nil {
		t.Fatal(err)
	}
	got = records(st, "landings")[0]
	if str(got, "display") != "HK Exit" || str(got, "server") != "198.51.100.3" || port(got) != 1081 {
		t.Fatalf("full LandingEdit did not preserve display or update server: %+v", got)
	}
}

func TestNodeAddBatchUseDefaultPSK(t *testing.T) {
	ctx := context.Background()
	ops, _ := newTestStateOps(t)
	stInit, err := ops.Init(ctx, InitOptions{Defaults: true, ServerIP: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	presetPSK := str(stInit, "snell_psk")
	if presetPSK != paths.DefaultSnellPSK {
		t.Fatalf("init snell_psk = %q, want %q", presetPSK, paths.DefaultSnellPSK)
	}

	added, err := ops.NodeAddBatch(ctx, []NodeAddOptions{
		{Type: "vless", Port: 20001, UseDefaultPSK: true},
		{Type: "snell", Port: 20002, UseDefaultPSK: true},
	})
	if err != nil {
		t.Fatalf("NodeAddBatch(UseDefaultPSK): %v", err)
	}
	if str(added[1], "psk") != presetPSK {
		t.Fatalf("batch snell PSK = %q, want preset %q", str(added[1], "psk"), presetPSK)
	}

	// Normal NodeAdd without --psk must still generate unique random PSKs.
	snell1, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "snell", Port: 20003})
	if err != nil {
		t.Fatalf("NodeAdd snell1: %v", err)
	}
	snell2, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "snell", Port: 20004})
	if err != nil {
		t.Fatalf("NodeAdd snell2: %v", err)
	}
	if str(snell1, "psk") == "" || str(snell1, "psk") == presetPSK || str(snell2, "psk") == presetPSK || str(snell1, "psk") == str(snell2, "psk") {
		t.Fatalf("normal NodeAdd must generate unique random PSKs: psk1=%q psk2=%q preset=%q", str(snell1, "psk"), str(snell2, "psk"), presetPSK)
	}
}

func TestForwardNodeCRUDRenderIsolationAndExport(t *testing.T) {
	ctx := context.Background()
	ops, svc := newTestStateOps(t)
	if _, err := ops.Init(ctx, InitOptions{Defaults: true, ServerIP: "203.0.113.10", Country: "JP", Flag: "JP", Loc: "Tokyo"}); err != nil {
		t.Fatal(err)
	}

	// Reject invalid forward options and reject forward options on proxy nodes.
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "forward", Port: 20010, Target: "bad host", TargetPort: 443}); err == nil {
		t.Fatal("accepted invalid forward target")
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "forward", Port: 20010, Target: "198.51.100.1", TargetPort: 0}); err == nil {
		t.Fatal("accepted zero forward target_port")
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "forward", Port: 20010, Proto: "icmp", Target: "198.51.100.1", TargetPort: 443}); err == nil {
		t.Fatal("accepted invalid forward proto")
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "forward", Port: 20010, Target: "198.51.100.1", TargetPort: 443, BlockCN: true}); err == nil {
		t.Fatal("accepted block_cn on forward node")
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "vless", Port: 20011, Target: "198.51.100.1", TargetPort: 443}); err == nil {
		t.Fatal("accepted forward options on vless node")
	}

	// Default protocol is tcp+udp; tcp forward coexists with udp tuic on same port.
	fwdBoth, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "forward", Port: 20010, Target: "relay.example.org", TargetPort: 8443})
	if err != nil {
		t.Fatalf("NodeAdd forward default: %v", err)
	}
	if str(fwdBoth, "type") != "forward" || str(fwdBoth, "protocol") != "tcp+udp" || str(fwdBoth, "tag") != "forward-20010" || str(fwdBoth, "name") != "JPTokyo-forward" {
		t.Fatalf("unexpected default forward node: %+v", fwdBoth)
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "tuic", Port: 20012}); err != nil {
		t.Fatalf("NodeAdd tuic: %v", err)
	}
	if _, err := ops.NodeAdd(ctx, NodeAddOptions{Type: "forward", Port: 20012, Proto: "tcp", Target: "198.51.100.2", TargetPort: 443}); err != nil {
		t.Fatalf("tcp forward should coexist with udp tuic: %v", err)
	}
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 3, Proto: "tcp+udp"}); err == nil {
		t.Fatal("switching tcp forward to tcp+udp must conflict with udp tuic")
	}
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 3, Port: 20013, Proto: "udp", Target: "198.51.100.3", TargetPort: 5353, Name: "DNS转发"}); err != nil {
		t.Fatalf("NodeEdit forward: %v", err)
	}
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 3, SNI: "example.com"}); err == nil {
		t.Fatal("forward node must reject SNI edit")
	}
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 2, Target: "198.51.100.9"}); err == nil {
		t.Fatal("non-forward node must reject target edit")
	}
	if err := ops.Validate(); err != nil {
		t.Fatalf("Validate with forward nodes: %v", err)
	}
	if svc.starts < 3 {
		t.Fatalf("expected restarts on forward add/edit, starts=%d", svc.starts)
	}

	// Add blocked domain and verify forward route rules precede sniff/block and survive empty users.
	if _, err := ops.DomainAdd(ctx, "block", []string{"blocked.example"}); err != nil {
		t.Fatal(err)
	}
	st, err := ops.read()
	if err != nil {
		t.Fatal(err)
	}
	table := FormatNodesTable(st)
	if !strings.Contains(table, "转发:relay.example.org:8443") || !strings.Contains(table, "转发:198.51.100.3:5353") || strings.Contains(table, "(tcp+udp)") || strings.Contains(table, "(udp)") {
		t.Fatalf("unexpected node table:\n%s", table)
	}

	// inventory.Inbounds must exclude forward nodes (never synced to center or subscriptions).
	ibs, err := inventory.Inbounds(st)
	if err != nil {
		t.Fatalf("inventory.Inbounds: %v", err)
	}
	if len(ibs) != 1 || ibs[0].Type != "tuic-direct" {
		t.Fatalf("forward nodes leaked into center inventory: %+v", ibs)
	}

	// Export: excluded from Clash YAML and single-user info, shown in full info.
	p := Layout(os.Getenv("TEST_ROOT"), ops.StatePath)
	fullInfo, yamlBytes, err := Export(st, p, "")
	if err != nil {
		t.Fatalf("Export full: %v", err)
	}
	if strings.Contains(string(yamlBytes), "relay.example.org") || strings.Contains(string(yamlBytes), "DNS转发") {
		t.Fatalf("forward node leaked into Clash YAML:\n%s", yamlBytes)
	}
	if !strings.Contains(string(fullInfo), "类型: 端口转发\n") || !strings.Contains(string(fullInfo), "relay.example.org:8443") || strings.Contains(string(fullInfo), "(TCP+UDP)") {
		t.Fatalf("full info missing forward summary:\n%s", fullInfo)
	}
	userInfo, userYAML, err := Export(st, p, "myself")
	if err != nil {
		t.Fatalf("Export user: %v", err)
	}
	if strings.Contains(string(userInfo), "relay.example.org") || strings.Contains(string(userYAML), "relay.example.org") {
		t.Fatalf("forward node leaked into per-user export:\n%s\n%s", userInfo, userYAML)
	}

	// Render with zero enabled users must still emit forward direct inbounds and bypass sniff.
	st["users"] = []any{}
	rendered, err := Render(st, p)
	if err != nil {
		t.Fatalf("Render with empty users and forward nodes: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(rendered, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("expected 2 forward inbounds with 0 users, got %d: %s", len(inbounds), rendered)
	}
	ib0 := inbounds[0].(map[string]any)
	if ib0["type"] != "direct" || ib0["override_address"] != "relay.example.org" || ib0["override_port"] != float64(8443) {
		t.Fatalf("unexpected tcp+udp forward inbound: %+v", ib0)
	}
	if _, hasNet := ib0["network"]; hasNet {
		t.Fatalf("tcp+udp forward inbound must omit network field: %+v", ib0)
	}
	ib1 := inbounds[1].(map[string]any)
	if ib1["type"] != "direct" || ib1["network"] != "udp" || ib1["tag"] != "forward-20013" || ib1["override_port"] != float64(5353) {
		t.Fatalf("unexpected udp forward inbound: %+v", ib1)
	}
	rules := cfg["route"].(map[string]any)["rules"].([]any)
	first := rules[0].(map[string]any)
	if first["action"] != "route" || first["outbound"] != "direct" {
		t.Fatalf("expected forward route rule before sniff/block, got rules=%+v", rules)
	}
	exp := cfg["experimental"].(map[string]any)["v2ray_api"].(map[string]any)["stats"].(map[string]any)["inbounds"].([]any)
	if len(exp) != 2 {
		t.Fatalf("expected forward inbound tags in v2ray_api stats, got %+v", exp)
	}

	// Normalize fills missing protocol on forward nodes with tcp+udp.
	legacy := object{"nodes": []any{object{"type": "forward", "tag": "forward-20020", "port": 20020, "target": "198.51.100.4", "target_port": 443}}}
	if err := Normalize(legacy, false); err != nil {
		t.Fatalf("Normalize forward: %v", err)
	}
	if records(legacy, "nodes")[0]["protocol"] != "tcp+udp" {
		t.Fatalf("Normalize did not default forward protocol to tcp+udp: %+v", records(legacy, "nodes")[0])
	}

	if err := ops.NodeDel(ctx, []int{1, 3}); err != nil {
		t.Fatalf("NodeDel forward: %v", err)
	}
}
