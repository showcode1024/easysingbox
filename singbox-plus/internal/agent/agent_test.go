package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/config"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/v2stats"
)

type fakeService struct {
	mu     sync.Mutex
	epoch  string
	starts int
}

func (f *fakeService) Probe() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.epoch == "" {
		return "", errors.New("not running")
	}
	return f.epoch, nil
}
func (f *fakeService) Check(context.Context, string) error { return nil }
func (f *fakeService) Restart(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.epoch = fmt.Sprintf("boot:1:%d", f.starts)
	return nil
}
func (f *fakeService) Stop(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.epoch = ""
	return nil
}

func setupTestEnv(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("TEST_ROOT", root)
	cfgPath := DefaultConfigPath()
	statePath := DefaultStatePath()
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	rawState := map[string]any{
		"server_ip":       "203.0.113.10",
		"ip_version":      "ipv4",
		"uuid":            "550e8400-e29b-41d4-a716-446655440000",
		"private_key":     "priv",
		"public_key":      "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
		"short_id":        "aabb",
		"reality_sni":     "www.example.com",
		"tuic_sni":        "www.example.com",
		"tuic_pass":       "password01",
		"ss2022_pass":     "iE4r2V8mKp1sQ9xLw7tZnA==",
		"snell_psk":       "fe9b60649f5a77ef455895c205f5858d",
		"failover_secret": "0123456789abcdef0123456789abcdef",
		"nodes": []any{
			map[string]any{"type": "vless-direct", "name": "V1", "tag": "vless-direct-20001", "port": 20001},
		},
		"users": []any{
			map[string]any{
				"name":          "myself",
				"uuid":          "550e8400-e29b-41d4-a716-446655440000",
				"tuic_pass":     "password01",
				"ss2022_pass":   "TKNvIY1ASXkj1+pGGEDCJg==",
				"snell_userkey": "5e5f889d423e4eb4507717a5e0d4face",
				"enabled":       true,
			},
		},
	}
	b, _ := json.MarshalIndent(rawState, "", "  ")
	if err := os.WriteFile(statePath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return root, cfgPath, statePath
}

func TestStatusWhenConfigMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent.json")
	res, err := Execute(context.Background(), missing, Command{Action: "status"}, Options{
		Version:    "test",
		Probe:      func(string, bool) (string, error) { return "", errors.New("stopped") },
		SocketPath: filepath.Join(t.TempDir(), "missing.sock"),
	})
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	raw, _ := json.Marshal(res)
	s := string(raw)
	if !strings.Contains(s, `"configured":false`) || !strings.Contains(s, `"status":"standalone"`) {
		t.Fatalf("unexpected status JSON: %s", s)
	}
}

func TestJoinHasNoNullFieldsAndAppliesUsers(t *testing.T) {
	_, cfgPath, statePath := setupTestEnv(t)
	uid := "u_11111111111111111111111111111111"
	nid := "n_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	var rawJoinBody []byte
	var syncCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/agent/join":
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			rawJoinBody = buf.Bytes()
			_ = json.NewEncoder(w).Encode(model.JoinResponse{
				Protocol:      model.ProtocolVersion,
				NodeID:        nid,
				NodeName:      "test-node",
				NodeToken:     "tok_12345678901234567890123456789012",
				TZOffset:      480,
				ImportedCount: 0,
				Skipped:       []string{},
			})
		case "/api/agent/sync":
			syncCalls++
			var req model.SyncRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			if syncCalls == 2 && (req.AppliedRevision != 1 || req.ReportID != "" || req.Inbounds != nil) {
				t.Errorf("invalid confirmation: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(model.SyncResponse{
				Protocol: model.ProtocolVersion,
				NodeID:   nid,
				Revision: 1,
				TZOffset: 480,
				Users: []model.ManagedUser{{
					ID:           uid,
					Name:         "myself",
					UUID:         "550e8400-e29b-41d4-a716-446655440000",
					TUICPass:     "password01",
					SS2022Pass:   "TKNvIY1ASXkj1+pGGEDCJg==",
					SnellUserKey: "5e5f889d423e4eb4507717a5e0d4face",
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := &fakeService{}
	opts := Options{
		AllowLoopbackHTTP: true,
		Version:           "0.2.0",
		Service:           svc,
		Probe:             func(string, bool) (string, error) { return svc.Probe() },
		SocketPath:        filepath.Join(t.TempDir(), "no.sock"),
		Stderr:            &bytes.Buffer{},
	}
	res, err := Execute(context.Background(), cfgPath, Command{
		Action:      "join",
		URL:         srv.URL,
		Code:        "code_12345678901234567890123456789012",
		ImportLocal: false,
	}, opts)
	if err != nil {
		t.Fatalf("join failed: %v", err)
	}
	if strings.Contains(string(rawJoinBody), "previous_binding") || strings.Contains(string(rawJoinBody), ":null") {
		t.Fatalf("join payload contained null or previous_binding: %s", rawJoinBody)
	}
	if res["node_id"] != nid || syncCalls != 2 {
		t.Fatalf("unexpected join result=%v syncCalls=%d", res, syncCalls)
	}
	st, _ := ReadJSONMap(statePath)
	if st["management"] == nil {
		t.Fatal("expected state.management to be set after join sync")
	}
}

func TestSampleRestartDeltaInflightRetryAndAutoDetachOn401(t *testing.T) {
	root, cfgPath, statePath := setupTestEnv(t)
	uid := "u_11111111111111111111111111111111"
	nid := "n_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	logPath := filepath.Join(root, "sing-box.log")
	_ = os.WriteFile(logPath, nil, 0o600)

	// Pre-populate managed sb.json.
	rawState, _ := ReadJSONMap(statePath)
	rawState["management"] = map[string]any{"mode": "managed", "node_id": nid, "revision": 1}
	rawState["users"] = []any{map[string]any{
		"id": uid, "name": "alice", "stats_key": uid,
		"uuid": "550e8400-e29b-41d4-a716-446655440000", "tuic_pass": "password01",
		"ss2022_pass": "TKNvIY1ASXkj1+pGGEDCJg==", "snell_userkey": "5e5f889d423e4eb4507717a5e0d4face",
		"enabled": true,
	}}
	b, _ := json.MarshalIndent(rawState, "", "  ")
	_ = os.WriteFile(statePath, b, 0o600)

	cfg := &model.AgentConfig{
		Protocol:   model.ProtocolVersion,
		NodeID:     nid,
		NodeToken:  "tok_12345678901234567890123456789012",
		StatePath:  statePath,
		StateStore: DefaultAgentStatePath(),
	}
	var mu sync.Mutex
	var reportIDs []string
	var lastDelta []model.TrafficDelta
	var mode string = "fail500"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req model.SyncRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if req.ReportID != "" {
			reportIDs = append(reportIDs, req.ReportID)
			lastDelta = req.TrafficDelta
		}
		switch mode {
		case "fail500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		case "ok":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(model.SyncResponse{
				Protocol: model.ProtocolVersion,
				NodeID:   nid,
				Revision: 1,
				TZOffset: 480,
				Users:    []model.ManagedUser{{ID: uid, Name: "alice", UUID: "550e8400-e29b-41d4-a716-446655440000", TUICPass: "password01", SS2022Pass: "TKNvIY1ASXkj1+pGGEDCJg==", SnellUserKey: "5e5f889d423e4eb4507717a5e0d4face"}},
			})
		case "proxy":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("gateway login required"))
		case "401":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid","code":"auth_invalid"}`))
		}
	}))
	defer srv.Close()
	cfg.CenterURL = srv.URL
	_ = SaveConfig(cfgPath, cfg)

	curEpoch := "boot:1:100"
	curUp, curDown := int64(100), int64(200)
	svc := &fakeService{epoch: curEpoch}
	opts := Options{
		AllowLoopbackHTTP: true,
		Version:           "0.2.0",
		Service:           svc,
		LogPath:           logPath,
		SocketPath:        filepath.Join(t.TempDir(), "no.sock"),
		Stderr:            &bytes.Buffer{},
		Now:               func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
		Probe:             func(string, bool) (string, error) { return curEpoch, nil },
		StatsQuery: func(context.Context, string) (*v2stats.QueryStatsResponse, error) {
			return &v2stats.QueryStatsResponse{Stat: []v2stats.Stat{
				{Name: "user>>>" + uid + ">>>traffic>>>uplink", Value: curUp},
				{Name: "user>>>" + uid + ">>>traffic>>>downlink", Value: curDown},
			}}, nil
		},
	}

	st := &model.AgentState{AppliedRevision: 1, TZOffsetMinutes: 480}
	r := newRunner(cfgPath, cfg, st, opts)

	// Initial sample -> 100 / 200
	r.sampleAndScan(context.Background())
	// Same epoch increase -> +50 / +100
	curUp, curDown = 150, 300
	r.sampleAndScan(context.Background())
	// New epoch restart -> +20 / +30 (total 170 / 330)
	curEpoch = "boot:2:200"
	curUp, curDown = 20, 30
	r.sampleAndScan(context.Background())

	// First sync fails 500 -> inflight must be retained.
	if err := r.syncOnce(context.Background()); err == nil {
		t.Fatal("expected 500 sync error")
	}
	if r.state.Inflight == nil {
		t.Fatal("expected inflight report retained after failure")
	}
	firstID := r.state.Inflight.ID

	// Retry succeeds with identical report_id.
	mu.Lock()
	mode = "ok"
	mu.Unlock()
	if err := r.syncOnce(context.Background()); err != nil {
		t.Fatalf("retry sync failed: %v", err)
	}
	mu.Lock()
	if len(reportIDs) != 2 || reportIDs[0] != firstID || reportIDs[1] != firstID {
		t.Fatalf("report_id mismatch across retry: %v", reportIDs)
	}
	if len(lastDelta) != 1 || lastDelta[0].Up != 170 || lastDelta[0].Down != 330 {
		t.Fatalf("unexpected delta: %+v", lastDelta)
	}
	mu.Unlock()

	// A 401 without the center's error code must preserve the binding.
	mu.Lock()
	mode = "proxy"
	mu.Unlock()
	if _, err := Execute(context.Background(), cfgPath, Command{Action: "sync-once"}, opts); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("proxy 401: %v", err)
	}
	if _, err := LoadConfig(cfgPath); err != nil {
		t.Fatalf("proxy 401 removed binding: %v", err)
	}
	// The center's auth_invalid response triggers auto-detach.
	mu.Lock()
	mode = "401"
	mu.Unlock()
	res, err := Execute(context.Background(), cfgPath, Command{Action: "sync-once"}, opts)
	if err != nil {
		t.Fatalf("sync-once on 401 failed: %v", err)
	}
	if res["detached"] != true {
		t.Fatalf("expected detached=true on 401, got %v", res)
	}
	after, _ := ReadJSONMap(statePath)
	if after["management"] != nil {
		t.Fatal("expected state.management removed after 401 detach")
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected agent config removed after 401 detach")
	}
}

func TestApplyLocalRejectsManagedUserTamper(t *testing.T) {
	_, _, statePath := setupTestEnv(t)
	st, _ := ReadJSONMap(statePath)
	st["management"] = map[string]any{"mode": "managed", "node_id": "n_11111111111111111111111111111111", "revision": 1}
	b, _ := json.Marshal(st)
	_ = os.WriteFile(statePath, b, 0o600)

	tampered := filepath.Join(t.TempDir(), "cand.json")
	st["users"] = []any{}
	b2, _ := json.Marshal(st)
	_ = os.WriteFile(tampered, b2, 0o600)

	if err := config.ApplyLocal(context.Background(), tampered, false, "apply", nil); err == nil {
		t.Fatal("expected ApplyLocal to reject user tampering in managed mode")
	}
}
