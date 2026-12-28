package store

import (
	"path/filepath"
	"testing"
)

func TestRecordSkipsAbsentAliasWithoutCounterDrop(t *testing.T) {
	l, err := OpenLedger(filepath.Join(t.TempDir(), "absent.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Remember([]AliasEntry{
		{StatsKey: "u1", UserID: "u_1"},
		{StatsKey: "u2", UserID: "u_2"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Record("core1", map[string]Counter{
		"u1": {Uplink: 100, Downlink: 200},
		"u2": {Uplink: 50, Downlink: 60},
	}, 1000); err != nil {
		t.Fatal(err)
	}
	// u2 temporarily disappears from Stats API; u1 continues increasing.
	res, err := l.Record("core1", map[string]Counter{
		"u1": {Uplink: 150, Downlink: 260},
	}, 1010)
	if err != nil {
		t.Fatalf("expected absent alias to be skipped without ErrCounterDrop, got %v", err)
	}
	if res.Up != 50 || res.Down != 60 {
		t.Fatalf("unexpected delta: %+v", res)
	}
	// Actual backwards drop when present must still fail.
	if _, err := l.Record("core1", map[string]Counter{
		"u1": {Uplink: 120, Downlink: 260},
	}, 1020); err != ErrCounterDrop {
		t.Fatalf("expected ErrCounterDrop, got %v", err)
	}
}

func TestStartBindingClearsAuthErrorAndRejected(t *testing.T) {
	l, err := OpenLedger(filepath.Join(t.TempDir(), "rebind.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetMeta(map[string]any{"auth_error": true, "error_at": 123, "collector_error_at": 456}); err != nil {
		t.Fatal(err)
	}
	if err := l.StartBinding("reg-new", map[string]any{"node_id": "n_1"}); err != nil {
		t.Fatal(err)
	}
	authErr, err := l.MetaBool("auth_error", false)
	if err != nil || authErr {
		t.Fatalf("expected auth_error cleared after StartBinding, got %v (%v)", authErr, err)
	}
}
