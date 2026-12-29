package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeService struct {
	epoch      string
	starts     int
	stops      int
	checks     int
	checkErr   error
	restartErr error
	stopErr    error
	onRestart  func() error
	onCheck    func(path string) error
	keepEpoch  bool
}

func (f *fakeService) Probe() (string, error) {
	if f.epoch == "" {
		return "", errors.New("not running")
	}
	return f.epoch, nil
}

func (f *fakeService) Check(_ context.Context, path string) error {
	f.checks++
	if f.onCheck != nil {
		return f.onCheck(path)
	}
	return f.checkErr
}

func (f *fakeService) Restart(_ context.Context) error {
	f.starts++
	if f.onRestart != nil {
		if err := f.onRestart(); err != nil {
			return err
		}
	}
	if f.restartErr != nil {
		return f.restartErr
	}
	if !f.keepEpoch {
		f.epoch = fmt.Sprintf("pid-%d", f.starts)
	}
	return nil
}

func (f *fakeService) Stop(_ context.Context) error {
	f.stops++
	if f.stopErr != nil {
		return f.stopErr
	}
	f.epoch = ""
	return nil
}

func loadRuntimeFixture(t *testing.T) object {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fixtures", "runtime.json"))
	if err != nil {
		t.Fatalf("read runtime fixture: %v", err)
	}
	var state object
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("unmarshal runtime fixture: %v", err)
	}
	return state
}

func testPaths(t *testing.T) Paths {
	t.Helper()
	root := t.TempDir()
	p := Layout(root, filepath.Join(root, "etc", "sing-box", "sb.json"))
	for _, dir := range []string{filepath.Dir(p.Core), p.Data, filepath.Dir(p.Info)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	return p
}

func TestNormalizeLegacyStateAndDefaults(t *testing.T) {
	s := object{
		"uuid":        "550e8400-e29b-41d4-a716-446655440000",
		"short_id":    "abcd1234",
		"public_key":  "pk",
		"reality_sni": "example.com",
		"nodes": []any{
			object{
				"type": "vless-relay", "tag": "r1", "port": 20001,
				"landing_server": "198.51.100.1", "landing_port": 443, "landing_display": "Exit1",
			},
			object{
				"type": "vless-relay", "tag": "r2", "port": 20002,
				"landing_server": "198.51.100.1", "landing_port": 443, "landing_display": "Exit1",
			},
			object{"type": "snell-direct", "tag": "sn1", "port": 20003},
		},
	}
	if err := Normalize(s, true); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if s["state_schema"] != 2 || s["ip_version"] != "ipv4" {
		t.Fatalf("unexpected schema/ip_version: %v %v", s["state_schema"], s["ip_version"])
	}
	if s["ss2022_pass"] != "iE4r2V8mKp1sQ9xLw7tZnA==" || s["snell_psk"] != "fe9b60649f5a77ef455895c205f5858d" {
		t.Fatalf("defaults mismatch: %v %v", s["ss2022_pass"], s["snell_psk"])
	}
	users := records(s, "users")
	if len(users) != 1 || str(users[0], "ss2022_pass") == "" || str(users[0], "snell_userkey") == "" {
		t.Fatalf("default user missing ss2022/snell keys: %+v", users)
	}
	if users[0]["ss2022_pass"] == s["ss2022_pass"] || users[0]["snell_userkey"] == s["snell_psk"] {
		t.Fatal("user keys must be distinct from server keys")
	}
	landings := records(s, "landings")
	if len(landings) != 1 {
		t.Fatalf("expected deduplicated landing, got %d", len(landings))
	}
	nodes := records(s, "nodes")
	if nodes[0]["landing_id"] != landings[0]["id"] || nodes[1]["landing_id"] != landings[0]["id"] {
		t.Fatalf("nodes did not share migrated landing id: %+v", nodes)
	}
	if nodes[0]["landing_server"] != nil {
		t.Fatal("inline landing_server should be deleted after migration")
	}
	if nodes[2]["psk"] != s["snell_psk"] {
		t.Fatal("snell node should inherit snell_psk")
	}

	// Colliding legacy landing ID with different port/server must error.
	bad := object{
		"landings": []any{object{"id": "landing_1_2_3_4_443", "server": "9.9.9.9", "port": 443}},
		"nodes": []any{
			object{"type": "vless-relay", "outbound_type": "landing", "landing_server": "1.2.3.4", "landing_port": 443},
		},
	}
	if err := Normalize(bad, false); err == nil {
		t.Fatal("expected collision error for legacy landing ID")
	}
}

func TestRenderAllProtocolsRoutingAndConflicts(t *testing.T) {
	p := testPaths(t)
	state := loadRuntimeFixture(t)

	rendered, err := Render(state, p)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	var cfg object
	if err := json.Unmarshal(rendered, &cfg); err != nil {
		t.Fatalf("unmarshal rendered: %v", err)
	}
	inbs := records(cfg, "inbounds")
	if len(inbs) != 4 {
		t.Fatalf("inbounds len = %d, want 4", len(inbs))
	}
	for _, in := range inbs {
		if in["type"] == "shadowsocks" || in["type"] == "snell" {
			if got := len(records(in, "users")); got != 2 {
				t.Fatalf("%s inbound users len = %d, want 2", in["type"], got)
			}
		}
	}
	exp := cfg["experimental"].(object)
	if exp["clash_api"] == nil || exp["cache_file"] == nil {
		t.Fatalf("expected clash_api and cache_file in experimental: %+v", exp)
	}
	route := cfg["route"].(object)
	if len(records(route, "rule_set")) < 2 {
		t.Fatalf("expected geoip-cn and custom rule_set: %+v", route["rule_set"])
	}
	// Empty users omit all multi-user inbounds (VLESS/TUIC/SS-2022/Snell).
	state["users"] = []any{}
	emptyOut, err := Render(state, p)
	if err != nil {
		t.Fatalf("Render empty users: %v", err)
	}
	var emptyCfg object
	_ = json.Unmarshal(emptyOut, &emptyCfg)
	if got := len(records(emptyCfg, "inbounds")); got != 0 {
		t.Fatalf("empty-user inbounds len = %d, want 0", got)
	}

	// Duplicate stats_key rejected.
	dup := loadRuntimeFixture(t)
	dup["users"] = []any{
		object{"name": "a", "stats_key": "same", "uuid": "550e8400-e29b-41d4-a716-446655440000", "tuic_pass": "pass123456", "ss2022_pass": "TKNvIY1ASXkj1+pGGEDCJg==", "snell_userkey": "key_user_a"},
		object{"name": "b", "stats_key": "same", "uuid": "660e8400-e29b-41d4-a716-446655440000", "tuic_pass": "pass123456", "ss2022_pass": "AQEBAQEBAQEBAQEBAQEBAQ==", "snell_userkey": "key_user_b"},
	}
	if _, err := Render(dup, p); err == nil {
		t.Fatal("expected duplicate stats_key error")
	}

	// Duplicate SS-2022 user key rejected.
	dupSS := loadRuntimeFixture(t)
	dupSS["users"].([]any)[1].(object)["ss2022_pass"] = dupSS["users"].([]any)[0].(object)["ss2022_pass"]
	if _, err := Render(dupSS, p); err == nil {
		t.Fatal("expected duplicate ss2022_pass error")
	}

	// Duplicate Snell userkey rejected.
	dupSnell := loadRuntimeFixture(t)
	dupSnell["users"].([]any)[1].(object)["snell_userkey"] = dupSnell["users"].([]any)[0].(object)["snell_userkey"]
	if _, err := Render(dupSnell, p); err == nil {
		t.Fatal("expected duplicate snell_userkey error")
	}

	// Conflicting TCP port (two VLESS on same port) rejected.
	portDup := loadRuntimeFixture(t)
	ns := records(portDup, "nodes")
	ns[0]["type"] = "vless-direct"
	if _, err := Render(portDup, p); err == nil {
		t.Fatal("expected port conflict error")
	}
}

func TestExportSelectedUserOmitsPrivateKey(t *testing.T) {
	p := testPaths(t)
	state := loadRuntimeFixture(t)
	state["users"] = append(state["users"].([]any), object{
		"name": "bob", "uuid": "660e8400-e29b-41d4-a716-446655440000", "tuic_pass": "bobpass123",
		"ss2022_pass": "AgICAgICAgICAgICAgICAg==", "snell_userkey": "bob_snell_key_01", "enabled": true,
	})
	infoAll, yamlAll, err := Export(state, p, "")
	if err != nil {
		t.Fatalf("Export all: %v", err)
	}
	if !bytes.Contains(infoAll, []byte("REALITY PrivateKey:")) {
		t.Fatal("full export should contain private key")
	}
	if !bytes.Contains(yamlAll, []byte(`server: "2001:db8::1"`)) {
		t.Fatal("yaml should include IPv6 server address")
	}

	infoBob, yamlBob, err := Export(state, p, "bob")
	if err != nil {
		t.Fatalf("Export bob: %v", err)
	}
	if bytes.Contains(infoBob, []byte("REALITY PrivateKey:")) || bytes.Contains(infoBob, []byte("SS-2022 Server Key:")) {
		t.Fatal("selected user export leaked server header secrets")
	}
	if !bytes.Contains(yamlBob, []byte("type: ss")) || !bytes.Contains(yamlBob, []byte(`password: "iE4r2V8mKp1sQ9xLw7tZnA==:AgICAgICAgICAgICAgICAg=="`)) {
		t.Fatalf("bob YAML export missing multi-user ss2022 credentials:\n%s", yamlBob)
	}
	if !bytes.Contains(yamlBob, []byte("type: snell")) || !bytes.Contains(yamlBob, []byte(`userkey: "bob_snell_key_01"`)) {
		t.Fatalf("bob YAML export missing multi-user snell credentials:\n%s", yamlBob)
	}
	if bytes.Contains(yamlBob, []byte("alice_snell_key_01")) || bytes.Contains(yamlBob, []byte("AQEBAQEBAQEBAQEBAQEBAQ==")) {
		t.Fatal("bob export leaked alice's credentials")
	}
}

func TestManagerApplyNoRestartOnRenameAndRestartOnCertChange(t *testing.T) {
	p := testPaths(t)
	svc := &fakeService{}
	samples := 0
	m := Manager{Paths: p, Service: svc, Sample: func(context.Context) error { samples++; return nil }}

	state := loadRuntimeFixture(t)
	state["users"] = []any{
		object{"id": "u_11111111111111111111111111111111", "name": "alice", "stats_key": "u_11111111111111111111111111111111", "uuid": "550e8400-e29b-41d4-a716-446655440000", "tuic_pass": "pass123456", "ss2022_pass": "TKNvIY1ASXkj1+pGGEDCJg==", "snell_userkey": "5e5f889d423e4eb4507717a5e0d4face", "enabled": true},
	}
	if err := m.Apply(context.Background(), state, false); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	if svc.starts != 1 || p.RecoveryPending() {
		t.Fatalf("initial apply starts=%d pending=%v", svc.starts, p.RecoveryPending())
	}

	// Re-apply identical config -> no restart, no pre-stop sample.
	if err := m.Apply(context.Background(), state, false); err != nil {
		t.Fatalf("identical Apply: %v", err)
	}
	if svc.starts != 1 || samples != 0 {
		t.Fatalf("identical apply restarted=%d samples=%d", svc.starts, samples)
	}

	// Rename user with stable stats_key -> updates state & exports, zero restart.
	state["users"].([]any)[0].(object)["name"] = "aliceRenamed"
	if err := m.Apply(context.Background(), state, false); err != nil {
		t.Fatalf("rename Apply: %v", err)
	}
	if svc.starts != 1 {
		t.Fatalf("rename must not restart core, starts=%d", svc.starts)
	}
	infoBytes, _ := os.ReadFile(p.Info)
	if !bytes.Contains(infoBytes, []byte("aliceRenamed")) {
		t.Fatal("info export not refreshed after rename")
	}

	// Change TUIC cert/key bytes at the exact same path (same tuic_sni) -> must restart.
	cert, key, err := certificate(str(state, "tuic_sni"))
	if err != nil {
		t.Fatalf("generate replacement cert: %v", err)
	}
	if err := os.WriteFile(p.Cert, cert, 0o644); err != nil {
		t.Fatalf("write replacement cert: %v", err)
	}
	if err := os.WriteFile(p.Key, key, 0o640); err != nil {
		t.Fatalf("write replacement key: %v", err)
	}
	if err := m.Apply(context.Background(), state, false); err != nil {
		t.Fatalf("cert change Apply: %v", err)
	}
	if svc.starts != 2 || samples != 1 {
		t.Fatalf("cert change should restart once and sample once, starts=%d samples=%d", svc.starts, samples)
	}

	// Credential change -> must restart.
	state["users"].([]any)[0].(object)["tuic_pass"] = "newpass987"
	if err := m.Apply(context.Background(), state, false); err != nil {
		t.Fatalf("cred change Apply: %v", err)
	}
	if svc.starts != 3 {
		t.Fatalf("credential change should restart core, starts=%d", svc.starts)
	}
}

func TestManagerFaultInjectionAndRecovery(t *testing.T) {
	ctx := context.Background()

	t.Run("check failure keeps old state and running core", func(t *testing.T) {
		p := testPaths(t)
		svc := &fakeService{}
		m := Manager{Paths: p, Service: svc}
		base := loadRuntimeFixture(t)
		if err := m.Apply(ctx, base, false); err != nil {
			t.Fatalf("base Apply: %v", err)
		}
		oldCore, _ := os.ReadFile(p.Core)
		oldState, _ := os.ReadFile(p.State)

		next := loadRuntimeFixture(t)
		next["users"].([]any)[0].(object)["name"] = "changed"
		svc.checkErr = errors.New("syntax error")
		if err := m.Apply(ctx, next, false); err == nil {
			t.Fatal("expected check error")
		}
		afterCore, _ := os.ReadFile(p.Core)
		afterState, _ := os.ReadFile(p.State)
		if !bytes.Equal(oldCore, afterCore) || !bytes.Equal(oldState, afterState) || svc.starts != 1 || p.RecoveryPending() {
			t.Fatal("check failure altered live files or restarted core")
		}
	})

	t.Run("restart failure rolls back and cleans newly created cert files", func(t *testing.T) {
		p := testPaths(t)
		svc := &fakeService{restartErr: errors.New("boom")}
		m := Manager{Paths: p, Service: svc}
		state := loadRuntimeFixture(t)
		if err := m.Apply(ctx, state, false); err == nil {
			t.Fatal("expected restart error")
		}
		for _, target := range []string{p.Core, p.Cert, p.Key, p.SNI, p.State, p.Info, p.YAML, p.receipt()} {
			if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("newly created file %s survived rollback: %v", target, err)
			}
		}
		if svc.stops != 1 || p.RecoveryPending() {
			t.Fatalf("expected stop=1 and clean journal, got stops=%d pending=%v", svc.stops, p.RecoveryPending())
		}
	})

	t.Run("mid-write failure retains journal on failed rollback and recovers on retry", func(t *testing.T) {
		p := testPaths(t)
		svc := &fakeService{}
		m := Manager{Paths: p, Service: svc}
		base := loadRuntimeFixture(t)
		if err := m.Apply(ctx, base, false); err != nil {
			t.Fatalf("base Apply: %v", err)
		}
		oldCore, _ := os.ReadFile(p.Core)
		oldState, _ := os.ReadFile(p.State)

		// During restart, turn p.State into a non-empty directory so committing p.State
		// fails AND the automatic rollback also fails, proving the recovery point is kept.
		blocker := filepath.Join(p.State, "keep")
		next := loadRuntimeFixture(t)
		next["users"].([]any)[0].(object)["tuic_pass"] = "updatedpass"
		svc.onRestart = func() error {
			if err := os.Remove(p.State); err != nil {
				return err
			}
			if err := os.Mkdir(p.State, 0o700); err != nil {
				return err
			}
			return os.WriteFile(blocker, []byte("x"), 0o600)
		}
		err := m.Apply(ctx, next, false)
		if err == nil || !strings.Contains(err.Error(), "回滚失败") {
			t.Fatalf("expected rollback failure error, got %v", err)
		}
		if !p.RecoveryPending() {
			t.Fatal("failed rollback must keep recovery journal")
		}

		// Clear the fault and retry Recover -> idempotently restores old state and core.
		svc.onRestart = nil
		if err := os.RemoveAll(p.State); err != nil {
			t.Fatalf("clear blocker: %v", err)
		}
		if err := m.Recover(ctx); err != nil {
			t.Fatalf("retry Recover: %v", err)
		}
		if p.RecoveryPending() {
			t.Fatal("journal should be cleared after successful Recover")
		}
		gotCore, _ := os.ReadFile(p.Core)
		gotState, _ := os.ReadFile(p.State)
		if !bytes.Equal(oldCore, gotCore) || !bytes.Equal(oldState, gotState) {
			t.Fatal("Recover did not restore exact original core and state")
		}
	})

	t.Run("crash before restart marker restores files without restarting", func(t *testing.T) {
		p := testPaths(t)
		svc := &fakeService{}
		m := Manager{Paths: p, Service: svc}
		base := loadRuntimeFixture(t)
		if err := m.Apply(ctx, base, false); err != nil {
			t.Fatalf("base Apply: %v", err)
		}
		oldCore, _ := os.ReadFile(p.Core)
		if err := m.backup(true); err != nil {
			t.Fatalf("backup: %v", err)
		}
		if err := os.WriteFile(p.Core, []byte(`{"partial":true}`), 0o640); err != nil {
			t.Fatalf("corrupt core: %v", err)
		}
		startsBefore := svc.starts
		if err := m.Recover(ctx); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if svc.starts != startsBefore {
			t.Fatalf("pre-restart recovery must not restart core, before=%d after=%d", startsBefore, svc.starts)
		}
		gotCore, _ := os.ReadFile(p.Core)
		if !bytes.Equal(oldCore, gotCore) {
			t.Fatal("core not restored")
		}
	})

	t.Run("RestartExisting does not write receipt", func(t *testing.T) {
		p := testPaths(t)
		svc := &fakeService{}
		m := Manager{Paths: p, Service: svc}
		if err := os.WriteFile(p.Core, []byte(`{}`), 0o640); err != nil {
			t.Fatalf("write core: %v", err)
		}
		if err := m.RestartExisting(ctx); err != nil {
			t.Fatalf("RestartExisting: %v", err)
		}
		if svc.starts != 1 || svc.checks != 1 {
			t.Fatalf("expected check+restart, got checks=%d starts=%d", svc.checks, svc.starts)
		}
		if _, err := os.Stat(p.receipt()); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("RestartExisting must never fabricate a confirmation receipt")
		}
	})
}

func TestLocalServiceWaitReadyAndStartupTimeout(t *testing.T) {
	ctx := context.Background()

	t.Run("startupTimeout defaults to 15s and extends to 30s for remote rule_set", func(t *testing.T) {
		p := testPaths(t)
		svc := LocalService{Paths: p}
		if got := svc.startupTimeout(); got != 15*time.Second {
			t.Fatalf("missing core timeout = %v, want 15s", got)
		}
		if err := os.WriteFile(p.Core, []byte(`{"route":{"rule_set":[]}}`), 0o640); err != nil {
			t.Fatal(err)
		}
		if got := svc.startupTimeout(); got != 15*time.Second {
			t.Fatalf("empty rule_set timeout = %v, want 15s", got)
		}
		if err := os.WriteFile(p.Core, []byte(`{"route":{"rule_set":[{"type":"remote","tag":"geoip-cn"}]}}`), 0o640); err != nil {
			t.Fatal(err)
		}
		if got := svc.startupTimeout(); got != 30*time.Second {
			t.Fatalf("remote rule_set timeout = %v, want 30s", got)
		}
	})

	t.Run("succeeds only after Ready passes with matching new epoch", func(t *testing.T) {
		p := testPaths(t)
		probeCalls := 0
		readyCalls := 0
		svc := LocalService{
			Paths: p,
			Identify: func() (string, error) {
				probeCalls++
				if probeCalls == 1 {
					return "pid-1", nil
				}
				return "pid-2", nil
			},
			Ready: func(context.Context) error {
				readyCalls++
				if readyCalls == 1 {
					return errors.New("v2ray api starting")
				}
				return nil
			},
		}
		if err := svc.waitReady(ctx, "pid-1", 3*time.Second); err != nil {
			t.Fatalf("waitReady: %v", err)
		}
		if readyCalls != 2 {
			t.Fatalf("readyCalls = %d, want 2", readyCalls)
		}
		if probeCalls < 4 {
			t.Fatalf("probeCalls = %d, want >= 4 (old + fail tick + pass tick + post-ready verify)", probeCalls)
		}
	})

	t.Run("times out when process stays alive >1s but Ready never succeeds", func(t *testing.T) {
		p := testPaths(t)
		readyCalls := 0
		svc := LocalService{
			Paths:    p,
			Identify: func() (string, error) { return "pid-2", nil },
			Ready: func(context.Context) error {
				readyCalls++
				return errors.New("broken remote rule set")
			},
		}
		start := time.Now()
		err := svc.waitReady(ctx, "pid-1", 1250*time.Millisecond)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "核心启动超时") {
			t.Fatalf("expected startup timeout error, got %v", err)
		}
		if elapsed < time.Second || readyCalls < 3 {
			t.Fatalf("expected polling past 1s, elapsed=%v readyCalls=%d", elapsed, readyCalls)
		}
	})

	t.Run("fails if process dies right after Ready", func(t *testing.T) {
		p := testPaths(t)
		alive := true
		readyCalls := 0
		svc := LocalService{
			Paths: p,
			Identify: func() (string, error) {
				if !alive {
					return "", errors.New("not running")
				}
				return "pid-2", nil
			},
			Ready: func(context.Context) error {
				readyCalls++
				alive = false
				return nil
			},
		}
		err := svc.waitReady(ctx, "pid-1", 650*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "核心启动超时") {
			t.Fatalf("expected timeout when process dies after Ready, got %v", err)
		}
		if readyCalls != 1 {
			t.Fatalf("readyCalls = %d, want 1", readyCalls)
		}
	})
}
