package config

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if err := ops.NodeEdit(ctx, NodeEditOptions{Index: 1, Outbound: "direct"}); err != nil {
		t.Fatalf("NodeEdit direct: %v", err)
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
