package center

import (
	"testing"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
)

func TestTotalsAcrossUpgradeRetryAndPruning(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenStore(dir)
	must(err)
	defer func() { _ = s.Close() }()
	node, err := s.CreateNode("test", "admin")
	must(err)
	j, err := s.Join(model.JoinRequest{Protocol: model.ProtocolVersion, JoinCode: node["join_code"].(string)})
	must(err)
	u, err := s.SaveUser(map[string]any{"name": "tester", "quota_bytes": 100, "quota_period": "total", "node_ids": []any{j.NodeID}}, "admin", "")
	must(err)
	uid := u["id"].(string)
	// Simulate the previous v2 database with historical daily rows only.
	_, err = s.DB.Exec("DROP TABLE traffic_total")
	must(err)
	old := nowDate(480).AddDate(0, 0, -181).Format("2006-01-02")
	_, err = s.DB.Exec("INSERT INTO traffic_daily VALUES(?,?,?,?,?)", old, j.NodeID, uid, 70, 20)
	must(err)
	must(s.Close())
	s, err = OpenStore(dir)
	must(err)
	req := model.SyncRequest{
		Protocol: model.ProtocolVersion, NodeID: j.NodeID, ReportID: "increment",
		TrafficDelta: []model.TrafficDelta{{UserID: uid, Date: nowDate(480).Format("2006-01-02"), Up: 10, Down: 20}},
	}
	for i := 0; i < 2; i++ {
		resp, err := s.Sync(req, j.NodeToken)
		must(err)
		if len(resp.Users) != 0 {
			t.Fatal("over-quota user was sent to agent")
		}
	}
	s.Maintain(true)
	must(s.Close())
	s, err = OpenStore(dir)
	must(err)
	var rows int
	must(s.DB.QueryRow("SELECT COUNT(*) FROM traffic_daily").Scan(&rows))
	if rows != 1 {
		t.Fatalf("retained daily rows=%d", rows)
	}
	users, err := s.ListUsers("")
	must(err)
	user := users["users"].([]map[string]any)[0]
	if user["total"] != int64(120) || user["quota_used"] != int64(120) || user["quota_blocked"] != true || user["month"] != int64(30) {
		t.Errorf("unexpected user totals: %v", user)
	}
	nodes, err := s.ListNodes()
	must(err)
	dashboard, err := s.Overview()
	must(err)
	traffic, err := s.Traffic(uid, j.NodeID, 30, "")
	must(err)
	for _, v := range []any{
		nodes["nodes"].([]map[string]any)[0]["total"],
		dashboard["lifetime"].(map[string]int64)["total"],
		traffic["lifetime"].(map[string]int64)["total"],
		traffic["by_node"].([]map[string]any)[0]["total"],
	} {
		if v != int64(120) {
			t.Errorf("lifetime total = %v", v)
		}
	}
	resp, err := s.Sync(req, j.NodeToken)
	must(err)
	if len(resp.Users) != 0 {
		t.Fatal("maintenance unblocked total quota")
	}
	_, err = s.SaveUser(map[string]any{"quota_period": "monthly"}, "admin", uid)
	must(err)
	resp, err = s.Sync(req, j.NodeToken)
	must(err)
	if len(resp.Users) != 1 {
		t.Fatal("monthly quota included old traffic")
	}
}

func TestRevisionOnAssignmentChangesAndDelete(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(name string) model.JoinResponse {
		n, err := s.CreateNode(name, "admin")
		if err != nil {
			t.Fatal(err)
		}
		j, err := s.Join(model.JoinRequest{Protocol: model.ProtocolVersion, JoinCode: n["join_code"].(string)})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	a, b := add("A"), add("B")
	confirm := func(j model.JoinResponse) {
		req := model.SyncRequest{Protocol: model.ProtocolVersion, NodeID: j.NodeID}
		resp, err := s.Sync(req, j.NodeToken)
		if err != nil {
			t.Fatal(err)
		}
		req.AppliedRevision = resp.Revision
		if _, err := s.Sync(req, j.NodeToken); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int) {
		t.Helper()
		o, e := s.Overview()
		if e != nil || o["unsynced_nodes"] != want {
			t.Fatalf("pending=%v want %d err=%v", o["unsynced_nodes"], want, e)
		}
	}
	confirm(a)
	confirm(b)
	u, err := s.SaveUser(map[string]any{"name": "test", "node_ids": []any{a.NodeID}}, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	uid := u["id"].(string)
	check(1)
	confirm(a)
	check(0)
	if _, err = s.SaveUser(map[string]any{"quota_bytes": 100}, "admin", uid); err != nil {
		t.Fatal(err)
	}
	check(0)
	if _, err = s.SaveUser(map[string]any{"node_ids": []any{b.NodeID}}, "admin", uid); err != nil {
		t.Fatal(err)
	}
	check(2)
	confirm(a)
	confirm(b)
	check(0)
	if err = s.DeleteUser(uid, "admin"); err != nil {
		t.Fatal(err)
	}
	check(1)
}

func TestOverviewQuotaBucketsAndEmptyMonths(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Empty traffic_daily must only list the current month.
	usersResp, err := s.ListUsers("")
	if err != nil {
		t.Fatal(err)
	}
	period := usersResp["period"].(map[string]any)
	months := period["months"].([]string)
	if len(months) != 1 || months[0] != period["latest_month"] {
		t.Fatalf("empty months = %v, want [%v]", months, period["latest_month"])
	}

	// Overview buckets (enabled / quota_blocked / disabled) must be mutually exclusive.
	node, err := s.CreateNode("n", "admin")
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.Join(model.JoinRequest{Protocol: model.ProtocolVersion, JoinCode: node["join_code"].(string)})
	if err != nil {
		t.Fatal(err)
	}
	save := func(name string, enabled bool, quota int64) string {
		u, err := s.SaveUser(map[string]any{"name": name, "enabled": enabled, "quota_bytes": quota, "quota_period": "total", "node_ids": []any{j.NodeID}}, "admin", "")
		if err != nil {
			t.Fatal(err)
		}
		return u["id"].(string)
	}
	save("active", true, 0)
	blockedEnabled := save("blockedEnabled", true, 100)
	blockedDisabled := save("blockedDisabled", false, 100)
	save("disabled", false, 0)
	today := nowDate(480).Format("2006-01-02")
	_, err = s.Sync(model.SyncRequest{
		Protocol: model.ProtocolVersion, NodeID: j.NodeID, ReportID: "r1",
		TrafficDelta: []model.TrafficDelta{
			{UserID: blockedEnabled, Date: today, Up: 100},
			{UserID: blockedDisabled, Date: today, Up: 100},
		},
	}, j.NodeToken)
	if err != nil {
		t.Fatal(err)
	}
	ov, err := s.Overview()
	if err != nil {
		t.Fatal(err)
	}
	if ov["users"] != 4 || ov["enabled_users"] != 1 || ov["quota_blocked_users"] != 1 {
		t.Fatalf("unexpected overview buckets: users=%v enabled=%v quota_blocked=%v", ov["users"], ov["enabled_users"], ov["quota_blocked_users"])
	}
}
