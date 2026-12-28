package center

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
	"testing"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/agent"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/v2stats"
)

type noopService struct{ epoch string }

func (f *noopService) Probe() (string, error) {
	if f.epoch == "" {
		return "", errors.New("stopped")
	}
	return f.epoch, nil
}
func (f *noopService) Check(context.Context, string) error { return nil }
func (f *noopService) Restart(context.Context) error {
	f.epoch = "boot:1:1"
	return nil
}
func (f *noopService) Stop(context.Context) error {
	f.epoch = ""
	return nil
}

func TestE2ECenterAgentFullLifecycle(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := OpenStore(dataDir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// Empty DB check returns hasAdmin == false.
	hasAdmin, err := store.Check()
	if err != nil || hasAdmin {
		t.Fatalf("Check empty DB = (%v, %v), want (false, nil)", hasAdmin, err)
	}

	const adminPass = "GoCenterStrong!2026"
	if err := store.InitializeAdmin("admin", adminPass, false); err != nil {
		t.Fatalf("InitializeAdmin: %v", err)
	}
	srv, err := NewServer(store, "http://127.0.0.1", true, DefaultUpdateRepo)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	srv.Origin = ts.URL
	srv.PublicHost = strings.TrimPrefix(ts.URL, "http://")

	// Prepare node TEST_ROOT with local sb.json.
	nodeRoot := t.TempDir()
	t.Setenv("TEST_ROOT", nodeRoot)
	statePath := agent.DefaultStatePath()
	cfgPath := agent.DefaultConfigPath()
	logPath := filepath.Join(nodeRoot, "var", "log", "sing-box", "sing-box.log")
	_ = os.MkdirAll(filepath.Dir(statePath), 0o700)
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	_ = os.WriteFile(logPath, nil, 0o600)
	localState := map[string]any{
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
		"nodes":           []any{map[string]any{"type": "vless-direct", "name": "V1", "tag": "v1", "port": 20001}},
		"users": []any{map[string]any{
			"name": "myself", "uuid": "550e8400-e29b-41d4-a716-446655440000",
			"tuic_pass": "password01", "ss2022_pass": "TKNvIY1ASXkj1+pGGEDCJg==",
			"snell_userkey": "5e5f889d423e4eb4507717a5e0d4face", "enabled": true,
		}},
	}
	rawState, _ := json.Marshal(localState)
	_ = os.WriteFile(statePath, rawState, 0o600)

	// 1. Admin login + create node.
	httpDo := func(method, path string, body any, cookie, csrf, bearer string) (*http.Response, []byte) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Origin", ts.URL)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return resp, out.Bytes()
	}

	loginResp, loginBody := httpDo("POST", "/api/auth/login", map[string]any{"username": "admin", "password": adminPass}, "", "", "")
	if loginResp.StatusCode != 200 {
		t.Fatalf("login status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	var loginData map[string]any
	_ = json.Unmarshal(loginBody, &loginData)
	csrf := loginData["csrf"].(string)
	cookie := loginResp.Cookies()[0].Name + "=" + loginResp.Cookies()[0].Value

	nodeResp, nodeBody := httpDo("POST", "/api/admin/nodes", map[string]any{"name": "GoE2E"}, cookie, csrf, "")
	if nodeResp.StatusCode != 201 {
		t.Fatalf("create node status=%d body=%s", nodeResp.StatusCode, nodeBody)
	}
	var nodeData map[string]any
	_ = json.Unmarshal(nodeBody, &nodeData)
	nodeID := nodeData["node_id"].(string)
	joinCode := nodeData["join_code"].(string)

	// 2. Real agent Join --import-local -> triggers initial sync & applies managed user.
	svc := &noopService{}
	opts := agent.Options{
		AllowLoopbackHTTP: true,
		Version:           "0.2.0",
		Service:           svc,
		LogPath:           logPath,
		SocketPath:        filepath.Join(t.TempDir(), "no.sock"),
		Stderr:            &bytes.Buffer{},
		Probe:             func(string, bool) (string, error) { return svc.Probe() },
		StatsQuery: func(context.Context, string) (*v2stats.QueryStatsResponse, error) {
			return &v2stats.QueryStatsResponse{}, nil
		},
	}
	joinRes, err := agent.Execute(ctx, cfgPath, agent.Command{Action: "join", URL: ts.URL, Code: joinCode, ImportLocal: true}, opts)
	if err != nil {
		t.Fatalf("agent join failed: %v", err)
	}
	if joinRes["imported_count"] != 1 {
		t.Fatalf("imported_count=%v, want 1", joinRes["imported_count"])
	}

	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	usersData, _ := store.ListUsers("")
	uid := usersData["users"].([]map[string]any)[0]["id"].(string)

	if summary, err := store.Overview(); err != nil || summary["unsynced_nodes"] != 0 {
		t.Fatalf("initial config was not acknowledged: %v %v", summary, err)
	}
	// 3. Report traffic + activity with duplicate report_id idempotency check.
	today := time.Now().UTC().Add(8 * time.Hour).Format("2006-01-02")
	syncReq := model.SyncRequest{
		Protocol:        model.ProtocolVersion,
		NodeID:          nodeID,
		AgentVersion:    "0.2.0",
		AppliedRevision: 1,
		ServiceRunning:  true,
		ReportID:        "go-e2e-rep-1",
		TrafficDelta:    []model.TrafficDelta{{Date: today, UserID: uid, Up: 1200, Down: 2800}},
		DomainCounts:    []model.ActivityItem{{Date: today, UserID: uid, Value: "www.google.com", Count: 9}},
		SourceCounts:    []model.ActivityItem{{Date: today, UserID: uid, Value: "203.0.113.5", Count: 9}},
	}
	var sr1, sr2 model.SyncResponse
	r1, b1 := httpDo("POST", "/api/agent/sync", syncReq, "", "", cfg.NodeToken)
	r2, b2 := httpDo("POST", "/api/agent/sync", syncReq, "", "", cfg.NodeToken)
	if r1.StatusCode != 200 || r2.StatusCode != 200 {
		t.Fatalf("sync statuses=%d/%d body=%s/%s", r1.StatusCode, r2.StatusCode, b1, b2)
	}
	_ = json.Unmarshal(b1, &sr1)
	_ = json.Unmarshal(b2, &sr2)

	uList, _ := store.ListUsers("")
	if got := uList["users"].([]map[string]any)[0]["total"].(int64); got != 4000 {
		t.Fatalf("expected idempotent traffic total=4000, got %d", got)
	}

	// Verify /api/admin/activity returns top domains & source IPs.
	actResp, actBody := httpDo("GET", fmt.Sprintf("/api/admin/activity?user_id=%s&days=7", uid), nil, cookie, "", "")
	if actResp.StatusCode != 200 {
		t.Fatalf("activity status=%d body=%s", actResp.StatusCode, actBody)
	}
	if !strings.Contains(string(actBody), "www.google.com") || !strings.Contains(string(actBody), "203.0.113.5") {
		t.Fatalf("activity response missing expected rankings: %s", actBody)
	}

	// 4. Add/disable/over-quota user -> desired_hash bumps revision automatically.
	createResp, _ := httpDo("POST", "/api/admin/users", map[string]any{"name": "bob", "node_ids": []string{nodeID}}, cookie, csrf, "")
	if createResp.StatusCode != 201 {
		t.Fatalf("create bob status=%d", createResp.StatusCode)
	}
	if summary, err := store.Overview(); err != nil || summary["unsynced_nodes"] != 1 {
		t.Fatalf("missing pending revision before first pull: %v %v", summary, err)
	}
	syncReq.ReportID = ""
	syncReq.AppliedRevision = sr1.Revision
	_, b3 := httpDo("POST", "/api/agent/sync", syncReq, "", "", cfg.NodeToken)
	var sr3 model.SyncResponse
	_ = json.Unmarshal(b3, &sr3)
	if sr3.Revision <= sr1.Revision || len(sr3.Users) != 2 {
		t.Fatalf("expected rev bump & 2 users, got rev=%d users=%d", sr3.Revision, len(sr3.Users))
	}

	// Over-quota myself (total=4000 >= quota=3000) -> excluded from desired users.
	httpDo("POST", "/api/admin/users/"+uid, map[string]any{"quota_bytes": 3000, "quota_period": "monthly"}, cookie, csrf, "")
	syncReq.AppliedRevision = sr3.Revision
	_, b4 := httpDo("POST", "/api/agent/sync", syncReq, "", "", cfg.NodeToken)
	var sr4 model.SyncResponse
	_ = json.Unmarshal(b4, &sr4)
	if sr4.Revision <= sr3.Revision || len(sr4.Users) != 1 || sr4.Users[0].Name != "bob" {
		t.Fatalf("expected over-quota exclusion, got rev=%d users=%+v", sr4.Revision, sr4.Users)
	}

	// Verify subscription export works for bob.
	subInfo, err := store.SubscriptionInfo(sr4.Users[0].ID, "admin", false, nil)
	if err != nil {
		t.Fatalf("SubscriptionInfo: %v", err)
	}
	subResp, subBody := httpDo("GET", subInfo["url"].(string)+"/clash", nil, "", "", "")
	if subResp.StatusCode != 200 || !strings.Contains(string(subBody), "proxies:") {
		t.Fatalf("subscription clash status=%d body=%s", subResp.StatusCode, subBody)
	}

	if subInfo["nodes_count"] != 1 {
		t.Fatal("heartbeat without inventory cleared subscriptions")
	}
	syncReq.Inbounds = []model.InboundInfo{}
	if r, body := httpDo("POST", "/api/agent/sync", syncReq, "", "", cfg.NodeToken); r.StatusCode != 200 {
		t.Fatal(string(body))
	}
	subInfo, err = store.SubscriptionInfo(sr4.Users[0].ID, "admin", false, nil)
	if err != nil || subInfo["nodes_count"] != 0 {
		t.Fatal("last inbound still appears in subscription", err)
	}
	// 5. Revoke node -> real agent sync-once receives 401 and auto-detaches to standalone.
	revResp, _ := httpDo("POST", fmt.Sprintf("/api/admin/nodes/%s/revoke", nodeID), map[string]any{}, cookie, csrf, "")
	if revResp.StatusCode != 200 {
		t.Fatalf("revoke status=%d", revResp.StatusCode)
	}
	detRes, err := agent.Execute(ctx, cfgPath, agent.Command{Action: "sync-once"}, opts)
	if err != nil {
		t.Fatalf("sync-once on 401 failed: %v", err)
	}
	if detRes["detached"] != true {
		t.Fatalf("expected detached=true, got %v", detRes)
	}
	after, _ := agent.ReadJSONMap(statePath)
	if after["management"] != nil {
		t.Fatal("expected state.management removed after 401 detach")
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected agent config removed after 401 detach")
	}
}
