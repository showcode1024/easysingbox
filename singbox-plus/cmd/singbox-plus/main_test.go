package main

import (
	"bytes"
	"path/filepath"
	"regexp"
	"testing"
)

func TestRunSubcommands(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("--help exit = %d, want 0", code)
	}
	if code := run(nil); code != 2 {
		t.Fatalf("no args exit = %d, want 2", code)
	}
	if code := run([]string{"nonexistent"}); code != 2 {
		t.Fatalf("unknown cmd exit = %d, want 2", code)
	}
	if code := run([]string{"wrap"}); code != 2 {
		t.Fatalf("wrap without args exit = %d, want 2", code)
	}
	if code := run([]string{"failover", "only-one-arg"}); code != 2 {
		t.Fatalf("failover with 1 arg exit = %d, want 2", code)
	}
	if code := run([]string{"failover", "--config", "a", "b", "c"}); code != 2 {
		t.Fatalf("failover mixing flags and positional args exit = %d, want 2", code)
	}

	missingCfg := filepath.Join(t.TempDir(), "nonexistent-singbox-agent.json")
	if code := run([]string{"agent", "status", "--config", missingCfg}); code != 0 {
		t.Fatalf("agent status (trailing --config) exit = %d, want 0", code)
	}
	if code := run([]string{"agent", "--config", missingCfg, "status"}); code != 0 {
		t.Fatalf("agent status (leading --config) exit = %d, want 0", code)
	}
	if code := run([]string{"agent", "join"}); code != 2 {
		t.Fatalf("agent join without --url/--code exit = %d, want 2", code)
	}
	if code := run([]string{"agent", "unknown"}); code != 2 {
		t.Fatalf("agent unknown subcommand exit = %d, want 2", code)
	}
	if code := run([]string{"state", "landing-edit", "--index", "1"}); code != 2 {
		t.Fatalf("state landing-edit without --json-stdin or --display exit = %d, want 2", code)
	}
	if code := run([]string{"state", "landing-edit", "--index", "1", "--display", "   "}); code != 2 {
		t.Fatalf("state landing-edit with blank --display exit = %d, want 2", code)
	}
	if code := run([]string{"state", "node-add-batch", "badspec"}); code != 1 {
		t.Fatalf("state node-add-batch badspec exit = %d, want 1", code)
	}
	var help bytes.Buffer
	printUsage(&help)
	for _, pat := range []string{
		`state node-add .*--target`,
		`state node-add .*--random-key`,
		`state node-add .*--private-key`,
		`state node-add .*--short-id`,
		`state node-add .*--sni`,
		`state node-add .*--ss2022-key`,
		`state node-add .*--block-cn=true\|false`,
		`state node-edit .*--short-id`,
		`state node-edit .*--random-short-id`,
		`state node-edit .*--tuic-pass`,
		`state node-edit .*--random-tuic-pass`,
		`state node-edit .*--ss2022-key`,
		`state node-edit .*--random-ss2022-key`,
		`state node-edit .*--psk`,
		`state node-edit .*--random-psk`,
	} {
		if !regexp.MustCompile(pat).Match(help.Bytes()) {
			t.Fatalf("--help missing capability pattern %q:\n%s", pat, help.String())
		}
	}
}
