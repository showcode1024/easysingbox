package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
)

type postFunc func(string, map[string]any) (map[string]any, error)

func (p postFunc) Post(ctx context.Context, path string, body any, auth bool) (map[string]any, error) {
	return p(path, body.(map[string]any))
}

func TestLegacyMigrationAndLostAck(t *testing.T) {
	root, cfg, state, center, _ := setupTestEnv(t)
	db := filepath.Join(root, "custom", "agent.db")
	l, err := store.OpenLedger(db)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.SetMeta(map[string]any{"applied_revision": 17}); err != nil {
		t.Fatal(err)
	}
	if err = l.Remember([]store.AliasEntry{{StatsKey: center.userID, UserID: center.userID}}); err != nil {
		t.Fatal(err)
	}
	if _, err = l.Record("epoch", map[string]store.Counter{center.userID: {Uplink: 9}}, 2000000000); err != nil {
		t.Fatal(err)
	}
	st, _ := ReadJSONMap(state)
	st["management"] = map[string]any{"mode": "managed", "node_id": center.nodeID, "revision": 17, "applying_revision": 18}
	st["users"] = []map[string]any{center.lastDesiredUser}
	if err = AtomicJSON(state, st); err != nil {
		t.Fatal(err)
	}
	old := map[string]any{"db_path": db, "state_path": state, "center_url": "https://example.org", "node_token": "private", "registration_id": "binding", "node_id": center.nodeID, "status": "active", "previous_ledgers": []string{"previous"}}
	if err = AtomicJSON(cfg, old); err != nil {
		t.Fatal(err)
	}
	var sent store.Batch
	calls := 0
	opts := Options{TransportOverride: postFunc(func(path string, body map[string]any) (map[string]any, error) {
		calls++
		b := body["batches"].([]store.Batch)
		if len(b) != 1 {
			t.Fatal(b)
		}
		if calls == 1 {
			sent = b[0]
			return nil, errors.New("lost ACK")
		}
		if b[0].Seq != sent.Seq || b[0].Epoch != sent.Epoch || b[0].Rows[0] != sent.Rows[0] {
			t.Fatal("replaced batch")
		}
		return map[string]any{"node_id": center.nodeID, "status": "active", "ack": []any{map[string]any{"epoch": sent.Epoch, "seq": sent.Seq}}}, nil
	})}
	c, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.ledger.Summary()
	if s.AppliedRevision != 17 || s.Pending == nil || s.Pending.Revision != 18 || c.config["node_token"] != "private" || c.config["status"] != nil || c.config["previous_ledgers"] == nil {
		t.Fatal(s)
	}
	if _, err = os.Stat(db + ".before-coordinator"); err != nil {
		t.Fatal(err)
	}
	if _, err = c.SyncOnce(context.Background(), true, true); err == nil {
		t.Fatal("lost response")
	}
	c, err = New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.SyncOnce(context.Background(), true, true); err != nil {
		t.Fatal(err)
	}
	s, _ = c.ledger.Summary()
	if s.PendingBatches != 0 || s.Usage[0].Up != 9 || s.AppliedRevision != 17 {
		t.Fatal(s)
	}
	if err = os.Rename(db, db+".saved"); err != nil {
		t.Fatal(err)
	}
	if _, err = New(cfg, opts); err == nil {
		t.Fatal("missing bound ledger silently recreated")
	}
	if _, err = os.Stat(db); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
