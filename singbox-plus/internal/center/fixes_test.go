package center

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
)

func TestSyncDetachRecordsFinalTrafficAndRemovesFromSubscriptions(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer s.Close()

	created, err := s.CreateNode("JP01", "admin")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	ib := model.InboundInfo{
		Type:      "vless",
		Name:      "V1",
		Tag:       "v1",
		Port:      20001,
		Server:    "203.0.113.10",
		SNI:       "www.example.com",
		PublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
		ShortID:   "aabb",
	}
	joined, err := s.Join(model.JoinRequest{
		Protocol: model.ProtocolVersion,
		JoinCode: created["join_code"].(string),
		Hostname: "jp01.local",
		Inbounds: []model.InboundInfo{ib},
	})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	uRes, err := s.SaveUser(map[string]any{"name": "alice", "node_ids": []any{joined.NodeID}}, "admin", "")
	if err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	uid := uRes["id"].(string)

	// Confirm subscription has 1 active node before detach.
	subBefore, err := s.SubscriptionInfo(uid, "admin", false, nil)
	if err != nil {
		t.Fatalf("SubscriptionInfo before: %v", err)
	}
	if subBefore["nodes_count"] != 1 {
		t.Fatalf("nodes_count before detach = %v, want 1", subBefore["nodes_count"])
	}

	// Send final traffic & activity with Detach: true.
	today := nowDate(480).Format("2006-01-02")
	resp, err := s.Sync(model.SyncRequest{
		Protocol:        model.ProtocolVersion,
		NodeID:          joined.NodeID,
		AgentVersion:    "0.2.0",
		AppliedRevision: 1,
		ServiceRunning:  true,
		ReportID:        "final-detach-report",
		TrafficDelta:    []model.TrafficDelta{{Date: today, UserID: uid, Up: 1500, Down: 3500}},
		DomainCounts:    []model.ActivityItem{{Date: today, UserID: uid, Value: "example.org", Count: 4}},
		SourceCounts:    []model.ActivityItem{{Date: today, UserID: uid, Value: "198.51.100.7", Count: 4}},
		Detach:          true,
	}, joined.NodeToken)
	if err != nil {
		t.Fatalf("Sync(Detach:true): %v", err)
	}
	if resp.Protocol != model.ProtocolVersion || resp.NodeID != joined.NodeID || resp.Users == nil || len(resp.Users) != 0 {
		t.Fatalf("unexpected detach response: %+v", resp)
	}

	// Final traffic delta & activity must be preserved.
	usersData, err := s.ListUsers("")
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	u := usersData["users"].([]map[string]any)[0]
	if u["up"] != int64(1500) || u["down"] != int64(3500) || u["total"] != int64(5000) {
		t.Fatalf("final traffic lost after detach: %+v", u)
	}
	actData, err := s.Activity(uid, joined.NodeID, "", 7)
	if err != nil {
		t.Fatalf("Activity: %v", err)
	}
	if actData["summary"].(map[string]any)["domain_hits"] != int64(4) {
		t.Fatalf("final activity lost after detach: %+v", actData["summary"])
	}

	// Node must be detached, unregistered, and audit logged.
	nodesData, err := s.ListNodes()
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	n := nodesData["nodes"].([]map[string]any)[0]
	if n["status"] != "detached" || n["registered"] != false || n["service_running"] != false || n["applied_revision"] != int64(0) {
		t.Fatalf("unexpected node state after detach: %+v", n)
	}
	logsData, err := s.Logs()
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	foundAudit := false
	for _, entry := range logsData["logs"].([]map[string]any) {
		if entry["action"] == "node.detached" && entry["actor"] == joined.NodeID && strings.Contains(entry["detail"].(string), "JP01：节点主动解绑，保留历史流量") {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("missing node.detached audit log entry: %+v", logsData["logs"])
	}

	// Node must be excluded from subscriptions immediately.
	subAfter, err := s.SubscriptionInfo(uid, "admin", false, nil)
	if err != nil {
		t.Fatalf("SubscriptionInfo after: %v", err)
	}
	if subAfter["nodes_count"] != 0 {
		t.Fatalf("nodes_count after detach = %v, want 0", subAfter["nodes_count"])
	}
	subTok := strings.TrimPrefix(subAfter["url"].(string), "/sub/")
	var ae *APIError
	if _, _, _, err := s.RenderSubscription(subTok, "clash", "", ""); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("RenderSubscription after detach err=%v, want 409", err)
	}

	// Subsequent sync with old token must be rejected with 401.
	if _, err := s.Sync(model.SyncRequest{Protocol: model.ProtocolVersion, NodeID: joined.NodeID}, joined.NodeToken); !errors.As(err, &ae) || ae.Status != 401 {
		t.Fatalf("post-detach Sync err=%v, want 401", err)
	}
}

func TestSetNodeUsersAPIAndStore(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer s.Close()

	const adminPass = "CenterBatchUsers!2026"
	if err := s.InitializeAdmin("admin", adminPass, false); err != nil {
		t.Fatalf("InitializeAdmin: %v", err)
	}
	srv, err := NewServer(s, "http://127.0.0.1", true, DefaultUpdateRepo)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	srv.Origin = ts.URL
	srv.PublicHost = strings.TrimPrefix(ts.URL, "http://")

	// Create one active node and one unjoined node.
	nActive, err := s.CreateNode("ActiveNode", "admin")
	if err != nil {
		t.Fatalf("CreateNode active: %v", err)
	}
	joined, err := s.Join(model.JoinRequest{Protocol: model.ProtocolVersion, JoinCode: nActive["join_code"].(string)})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	nUnjoined, err := s.CreateNode("UnjoinedNode", "admin")
	if err != nil {
		t.Fatalf("CreateNode unjoined: %v", err)
	}
	unjoinedID := nUnjoined["node_id"].(string)

	// Confirm initial sync baseline so revision == applied_revision.
	sync1, err := s.Sync(model.SyncRequest{Protocol: model.ProtocolVersion, NodeID: joined.NodeID}, joined.NodeToken)
	if err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	if _, err := s.Sync(model.SyncRequest{Protocol: model.ProtocolVersion, NodeID: joined.NodeID, AppliedRevision: sync1.Revision}, joined.NodeToken); err != nil {
		t.Fatalf("ack Sync: %v", err)
	}

	u1, err := s.SaveUser(map[string]any{"name": "user1"}, "admin", "")
	if err != nil {
		t.Fatalf("SaveUser u1: %v", err)
	}
	u2, err := s.SaveUser(map[string]any{"name": "user2"}, "admin", "")
	if err != nil {
		t.Fatalf("SaveUser u2: %v", err)
	}
	uid1, uid2 := u1["id"].(string), u2["id"].(string)

	// ListNodes returns non-nil empty user_ids before any assignment.
	nodesBefore, err := s.ListNodes()
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	for _, item := range nodesBefore["nodes"].([]map[string]any) {
		uids, ok := item["user_ids"].([]string)
		if !ok || uids == nil || len(uids) != 0 {
			t.Fatalf("expected non-nil empty user_ids, got %#v", item["user_ids"])
		}
	}

	// Reject inactive node (409), missing node (404), duplicate user ID (400), unknown user (409).
	var ae *APIError
	if _, err := s.SetNodeUsers(unjoinedID, []any{uid1}, "admin"); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("SetNodeUsers on unjoined node err=%v, want 409", err)
	}
	if _, err := s.SetNodeUsers("n_"+strings.Repeat("a", 32), []any{uid1}, "admin"); !errors.As(err, &ae) || ae.Status != 404 {
		t.Fatalf("SetNodeUsers on missing node err=%v, want 404", err)
	}
	if _, err := s.SetNodeUsers(joined.NodeID, []any{uid1, uid1}, "admin"); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("SetNodeUsers duplicate uid err=%v, want 400", err)
	}
	if _, err := s.SetNodeUsers(joined.NodeID, []any{"u_" + strings.Repeat("f", 32)}, "admin"); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("SetNodeUsers unknown user err=%v, want 409", err)
	}

	// Login via HTTP and test POST /api/admin/nodes/{id}/users.
	httpDo := func(method, path string, body any, cookie, csrf string) (*http.Response, []byte) {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", ts.URL)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return resp, out.Bytes()
	}
	loginResp, loginBody := httpDo("POST", "/api/auth/login", map[string]any{"username": "admin", "password": adminPass}, "", "")
	if loginResp.StatusCode != 200 {
		t.Fatalf("login=%d body=%s", loginResp.StatusCode, loginBody)
	}
	var loginData map[string]any
	_ = json.Unmarshal(loginBody, &loginData)
	csrf := loginData["csrf"].(string)
	cookie := loginResp.Cookies()[0].Name + "=" + loginResp.Cookies()[0].Value

	// Invalid payload type -> 400.
	badResp, _ := httpDo("POST", "/api/admin/nodes/"+joined.NodeID+"/users", map[string]any{"user_ids": "not-an-array"}, cookie, csrf)
	if badResp.StatusCode != 400 {
		t.Fatalf("bad user_ids status=%d, want 400", badResp.StatusCode)
	}

	// Assign u1 + u2 via HTTP.
	resp, body := httpDo("POST", "/api/admin/nodes/"+joined.NodeID+"/users", map[string]any{"user_ids": []string{uid1, uid2}}, cookie, csrf)
	if resp.StatusCode != 200 {
		t.Fatalf("POST /users status=%d body=%s", resp.StatusCode, body)
	}
	var res map[string]any
	_ = json.Unmarshal(body, &res)
	if res["ok"] != true || res["changed"] != true || res["requires_sync"] != true || res["users_count"] != float64(2) {
		t.Fatalf("unexpected POST /users response: %+v", res)
	}

	// Revision must have bumped and ListNodes must include both user_ids.
	sync2, err := s.Sync(model.SyncRequest{Protocol: model.ProtocolVersion, NodeID: joined.NodeID, AppliedRevision: sync1.Revision}, joined.NodeToken)
	if err != nil {
		t.Fatalf("Sync after SetNodeUsers: %v", err)
	}
	if sync2.Revision <= sync1.Revision || len(sync2.Users) != 2 {
		t.Fatalf("expected rev > %d and 2 users, got rev=%d users=%d", sync1.Revision, sync2.Revision, len(sync2.Users))
	}
	nodesAfter, err := s.ListNodes()
	if err != nil {
		t.Fatalf("ListNodes after: %v", err)
	}
	wantIDs := []string{uid1, uid2}
	sort.Strings(wantIDs)
	foundNode := false
	for _, item := range nodesAfter["nodes"].([]map[string]any) {
		if item["id"] == joined.NodeID {
			foundNode = true
			got := item["user_ids"].([]string)
			sort.Strings(got)
			if len(got) != 2 || got[0] != wantIDs[0] || got[1] != wantIDs[1] || item["users_count"] != 2 {
				t.Fatalf("node user_ids=%v users_count=%v want %v", got, item["users_count"], wantIDs)
			}
		}
	}
	if !foundNode {
		t.Fatal("active node missing from ListNodes")
	}

	// No-op update returns changed=false, requires_sync=false.
	noOp, err := s.SetNodeUsers(joined.NodeID, []any{uid2, uid1}, "admin")
	if err != nil {
		t.Fatalf("SetNodeUsers no-op: %v", err)
	}
	if noOp["changed"] != false || noOp["requires_sync"] != false || noOp["users_count"] != 2 {
		t.Fatalf("unexpected no-op result: %+v", noOp)
	}
}

func TestRenderSubscriptionDefaultAndLegacyTemplates(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer s.Close()

	node, err := s.CreateNode("HK01", "admin")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	joined, err := s.Join(model.JoinRequest{
		Protocol: model.ProtocolVersion,
		JoinCode: node["join_code"].(string),
		Inbounds: []model.InboundInfo{
			{Type: "vless", Name: "V1", Tag: "v1", Port: 20001, Server: "203.0.113.10", SNI: "www.example.com", PublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", ShortID: "aa"},
			{Type: "tuic", Name: "T1", Tag: "t1", Port: 20002, Server: "203.0.113.10", SNI: "www.example.com"},
		},
	})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	uRes, err := s.SaveUser(map[string]any{"name": "carol", "node_ids": []any{joined.NodeID}}, "admin", "")
	if err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	subInfo, err := s.SubscriptionInfo(uRes["id"].(string), "admin", false, nil)
	if err != nil {
		t.Fatalf("SubscriptionInfo: %v", err)
	}
	subTok := strings.TrimPrefix(subInfo["url"].(string), "/sub/")

	// 1. Settings exposes default_clash_template and default_node_name_template.
	settings, err := s.Settings()
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	if settings["default_clash_template"] != DefaultClashTemplate || settings["default_node_name_template"] != DefaultNodeNameTemplate {
		t.Fatalf("Settings missing default templates: %+v", settings)
	}

	// 2. DefaultClashTemplate renders {{proxy_names_yaml}} indented under DIRECT and includes LAN/CN GEOIP rules.
	body, ct, _, err := s.RenderSubscription(subTok, "clash", "", "")
	if err != nil {
		t.Fatalf("RenderSubscription default: %v", err)
	}
	if !strings.Contains(ct, "text/yaml") {
		t.Fatalf("unexpected content-type: %s", ct)
	}
	yamlOut := string(body)
	wantSnippets := []string{
		"    proxies:\n      - DIRECT\n      - \"HK01 · V1\"\n      - \"HK01 · T1\"\n",
		"rules:\n  - GEOIP,LAN,DIRECT,no-resolve\n  - GEOIP,CN,DIRECT\n  - \"MATCH,PROXY\"\n",
	}
	for _, want := range wantSnippets {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("default Clash output missing %q:\n%s", want, yamlOut)
		}
	}

	// 3. SaveSettings accepts {{proxy_names_yaml}} with custom indentation & column-0 fallback.
	customTmpl := "proxies:\n{{proxies}}\nproxy-groups:\n  - name: {{group_name}}\n    type: select\n    proxies:\n    {{proxy_names_yaml}}\n  - name: Fallback\n    type: fallback\n    proxies:\n{{proxy_names_yaml}}\nrules:\n{{rules}}\n"
	if err := s.SaveSettings(map[string]any{"clash_template": customTmpl}, "admin"); err != nil {
		t.Fatalf("SaveSettings custom proxy_names_yaml: %v", err)
	}
	bodyCustom, _, _, err := s.RenderSubscription(subTok, "clash", "", "")
	if err != nil {
		t.Fatalf("RenderSubscription custom: %v", err)
	}
	customOut := string(bodyCustom)
	if !strings.Contains(customOut, "    - \"HK01 · V1\"\n    - \"HK01 · T1\"\n") {
		t.Fatalf("custom 4-space indent not preserved:\n%s", customOut)
	}
	if !strings.Contains(customOut, "  - name: Fallback\n    type: fallback\n    proxies:\n      - \"HK01 · V1\"\n      - \"HK01 · T1\"\n") {
		t.Fatalf("column-0 {{proxy_names_yaml}} did not default to 6 spaces:\n%s", customOut)
	}

	// 4. Inline {{proxy_names_yaml}} (not on its own line) must be rejected by SaveSettings.
	inlineYAML := "proxies:\n{{proxies}}\nproxy-groups:\n  - name: {{group_name}}\n    type: select\n    proxies: {{proxy_names_yaml}}\nrules:\n{{rules}}\n"
	var ae *APIError
	if err := s.SaveSettings(map[string]any{"clash_template": inlineYAML}, "admin"); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("expected 400 for inline {{proxy_names_yaml}}, got %v", err)
	}

	// 5. Legacy saved template with `proxies: {{proxy_names}}` remains 100% backward compatible (JSON array).
	legacyTmpl := "mixed-port: 7890\nallow-lan: false\nmode: rule\nipv6: true\nlog-level: info\nproxies:\n{{proxies}}\nproxy-groups:\n  - name: {{group_name}}\n    type: select\n    proxies: {{proxy_names}}\nrules:\n{{rules}}\n"
	if err := s.SaveSettings(map[string]any{"clash_template": legacyTmpl}, "admin"); err != nil {
		t.Fatalf("SaveSettings legacy: %v", err)
	}
	bodyLegacy, _, _, err := s.RenderSubscription(subTok, "clash", "", "")
	if err != nil {
		t.Fatalf("RenderSubscription legacy: %v", err)
	}
	legacyOut := string(bodyLegacy)
	if !strings.Contains(legacyOut, `    proxies: ["HK01 · V1","HK01 · T1"]`) {
		t.Fatalf("legacy {{proxy_names}} JSON array broken:\n%s", legacyOut)
	}
}

func TestListUsersNodeOnlineFlag(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer s.Close()

	joinNode := func(name string) string {
		n, err := s.CreateNode(name, "admin")
		if err != nil {
			t.Fatalf("CreateNode %s: %v", name, err)
		}
		j, err := s.Join(model.JoinRequest{Protocol: model.ProtocolVersion, JoinCode: n["join_code"].(string)})
		if err != nil {
			t.Fatalf("Join %s: %v", name, err)
		}
		return j.NodeID
	}
	onlineID := joinNode("OnlineNode")
	offlineID := joinNode("OfflineNode")

	if _, err := s.SaveUser(map[string]any{"name": "dave", "node_ids": []any{onlineID, offlineID}}, "admin", ""); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	staleSeen := time.Now().Unix() - OnlineSeconds - 60
	if _, err := s.DB.Exec("UPDATE nodes SET last_seen=? WHERE id=?", staleSeen, offlineID); err != nil {
		t.Fatalf("update stale last_seen: %v", err)
	}

	usersData, err := s.ListUsers("")
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	nodes := usersData["users"].([]map[string]any)[0]["nodes"].([]map[string]any)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 assigned nodes, got %d", len(nodes))
	}
	gotOnline := map[string]bool{}
	for _, n := range nodes {
		v, ok := n["online"].(bool)
		if !ok {
			t.Fatalf("node %v missing bool online field: %+v", n["id"], n)
		}
		gotOnline[n["id"].(string)] = v
	}
	if !gotOnline[onlineID] || gotOnline[offlineID] {
		t.Fatalf("unexpected online flags: online=%v offline=%v", gotOnline[onlineID], gotOnline[offlineID])
	}
}
