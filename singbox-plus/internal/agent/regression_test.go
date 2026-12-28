package agent

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
)

type stubPoster struct {
	fn func(context.Context, string, any, bool) (map[string]any, error)
}

func (s stubPoster) Post(ctx context.Context, path string, body any, authenticated bool) (map[string]any, error) {
	return s.fn(ctx, path, body, authenticated)
}

func TestDetachVerifyFailureClearsPendingOp(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	dbPath := filepath.Join(dir, "agent.db")
	statePath := filepath.Join(dir, "state.json")

	if err := AtomicJSON(statePath, map[string]any{"users": []any{}, "nodes": []any{}}); err != nil {
		t.Fatal(err)
	}
	l, err := store.OpenLedger(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetMeta(map[string]any{"management": "managed", "applied_revision": 1}); err != nil {
		t.Fatal(err)
	}
	if err := AtomicJSON(cfgPath, map[string]any{
		"protocol":        Protocol,
		"center_url":      "http://127.0.0.1:9999",
		"node_id":         "n_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"node_token":      "tok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"registration_id": "reg1",
		"db_path":         dbPath,
		"state_path":      statePath,
	}); err != nil {
		t.Fatal(err)
	}
	failPoster := stubPoster{fn: func(context.Context, string, any, bool) (map[string]any, error) {
		return nil, &TransportError{Status: 503, Msg: "center down"}
	}}
	ag, err := New(cfgPath, Options{AllowLoopbackHTTP: true, TransportOverride: failPoster, Stderr: ioDiscard{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ag.Detach(context.Background(), false); err == nil {
		t.Fatal("expected detach verify failure")
	}
	sum, err := ag.Ledger().Summary()
	if err != nil {
		t.Fatal(err)
	}
	if sum.Pending != nil {
		t.Fatalf("expected pending_op cleared after verify failure, got %+v", sum.Pending)
	}
}
