//go:build unix

package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/config"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
)

func TestStateManagerSamplesViaAgentSocket(t *testing.T) {
	t.Setenv("TEST_ROOT", t.TempDir())
	path := paths.AgentSocket()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req struct {
			Cmd string `json:"cmd"`
		}
		if json.NewDecoder(conn).Decode(&req) != nil {
			return
		}
		received <- req.Cmd
		_, _ = conn.Write([]byte("{}\n"))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m := stateManager(paths.StateFile())
	if m.Sample == nil || m.Warn == nil {
		t.Fatal("missing restart hooks")
	}
	if err := m.Sample(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case cmd := <-received:
		if cmd != "sample-once" {
			t.Errorf("unexpected command %q", cmd)
		}
	case <-ctx.Done():
		t.Fatal("missing sample command")
	}
}

func TestSetIPNotifiesRunningAgentAfterCommit(t *testing.T) {
	t.Setenv("TEST_ROOT", t.TempDir())
	if _, err := (config.StateOps{}).Init(context.Background(), config.InitOptions{Defaults: true, ServerIP: "old.example.org"}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: paths.AgentSocket(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// No reader or reply while the command runs. Failed edits must not enqueue a sync.
	if runState([]string{"node-edit", "--index", "1", "--port", "0"}) == 0 ||
		runState([]string{"set-ip", "--ip", "invalid host"}) == 0 ||
		runState([]string{"set-ip", "--ip", "new.example.org"}) != 0 {
		t.Fatal("unexpected state exit code")
	}
	_ = ln.SetDeadline(time.Now().Add(time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var req struct{ Cmd string }
	if err := json.NewDecoder(c).Decode(&req); err != nil || req.Cmd != "sync-once" {
		t.Fatalf("socket request %+v, err=%v", req, err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if runState([]string{"set-ip", "--ip", "offline.example.org"}) != 0 {
		t.Fatal("missing agent blocked edit")
	}
}
