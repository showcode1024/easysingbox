package activity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/logrot"
)

func TestAggregatorScanBasicAndRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sing-box.log")
	uid := "u_11111111111111111111111111111111"
	known := map[string]bool{uid: true}

	// Pre-existing line must be skipped on first Scan (seek to end).
	initial := fmt.Sprintf("+0000 2026-12-28 00:00:00 INFO [1 0ms] inbound/vless[v1]: [%s] inbound connection to old.example.com:443\n", uid)
	if err := os.WriteFile(logPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	agg := NewAggregator()
	d, s := agg.Scan(logPath, "2026-12-28", known)
	if len(d) != 0 || len(s) != 0 {
		t.Fatalf("first scan should seek to end, got domains=%v sources=%v", d, s)
	}

	// Append source + target (with ANSI codes, IPv6, uppercase host, bad lines, unknown user, partial line).
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Join([]string{
		"\x1b[32m+0000 2026-12-28 00:01:00 INFO [100 0ms] inbound/vless[v1]: inbound connection from 203.0.113.5:54321\x1b[0m",
		fmt.Sprintf("+0000 2026-12-28 00:01:00 INFO [100 1ms] inbound/vless[v1]: [%s] inbound connection to WWW.Google.COM:443", uid),
		fmt.Sprintf("+0000 2026-12-28 00:01:01 INFO [100 2ms] inbound/vless[v1]: [%s] inbound connection to www.google.com:443", uid),
		"+0000 2026-12-28 00:01:02 INFO [101 0ms] inbound/tuic[t1]: inbound packet connection from [2001:db8::9]:12345",
		fmt.Sprintf("+0000 2026-12-28 00:01:02 INFO [101 1ms] inbound/tuic[t1]: [%s] inbound packet connection to example.org:443", uid),
		"+0000 2026-12-28 00:01:03 INFO [102 1ms] inbound/vless[v1]: [unknown_user] inbound connection to skip.example:80",
		"garbage line without markers",
		fmt.Sprintf("+0000 2026-12-28 00:01:04 INFO [103 1ms] inbound/vless[v1]: [%s] inbound connection to partial.example", uid), // no trailing newline
	}, "\n")
	if _, err := f.WriteString(lines); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	d, s = agg.Scan(logPath, "2026-12-28", known)
	if d["2026-12-28|"+uid+"|www.google.com"] != 2 {
		t.Fatalf("google count = %d, want 2 (all=%v)", d["2026-12-28|"+uid+"|www.google.com"], d)
	}
	if d["2026-12-28|"+uid+"|example.org"] != 1 {
		t.Fatalf("example.org count = %d, want 1", d["2026-12-28|"+uid+"|example.org"])
	}
	if len(d) != 2 {
		t.Fatalf("unexpected domains map: %v", d)
	}
	if s["2026-12-28|"+uid+"|203.0.113.5"] != 2 || s["2026-12-28|"+uid+"|2001:db8::9"] != 1 {
		t.Fatalf("unexpected sources map: %v", s)
	}

	// Finish partial line.
	f, _ = os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	_, _ = f.WriteString(":443\n")
	_ = f.Close()
	d, _ = agg.Scan(logPath, "2026-12-28", known)
	if d["2026-12-28|"+uid+"|partial.example"] != 1 {
		t.Fatalf("partial line not completed: %v", d)
	}

	// Truncate/rotate log file and ensure offset resets to 0.
	rotated := fmt.Sprintf("+0000 2026-12-28 00:02:00 INFO [200 0ms] inbound/vless[v1]: inbound connection from 198.51.100.2:4000\n+0000 2026-12-28 00:02:00 INFO [200 1ms] inbound/vless[v1]: [%s] inbound connection to after-rotate.example:443\n", uid)
	if err := os.WriteFile(logPath, []byte(rotated), 0o600); err != nil {
		t.Fatal(err)
	}
	d, s = agg.Scan(logPath, "2026-12-28", known)
	if d["2026-12-28|"+uid+"|after-rotate.example"] != 1 || s["2026-12-28|"+uid+"|198.51.100.2"] != 1 {
		t.Fatalf("rotation reset failed: domains=%v sources=%v", d, s)
	}
}

func TestAggregatorConnAndKeyLimits(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sing-box.log")
	uid := "u_22222222222222222222222222222222"
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	agg := NewAggregator()
	agg.Scan(logPath, "2026-12-28", map[string]bool{uid: true})

	var b strings.Builder
	for i := 0; i < MaxConnEntries+10; i++ {
		fmt.Fprintf(&b, "+0000 2026-12-28 00:00:00 INFO [%d 0ms] inbound/vless[v1]: inbound connection from 192.0.2.%d:1234\n", i, i%250)
	}
	for i := 0; i < MaxDomainKeys+20; i++ {
		fmt.Fprintf(&b, "+0000 2026-12-28 00:00:00 INFO [%d 1ms] inbound/vless[v1]: [%s] inbound connection to d%d.example:443\n", i, uid, i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	d, _ := agg.Scan(logPath, "2026-12-28", map[string]bool{uid: true})
	if len(d) != MaxDomainKeys {
		t.Fatalf("domain map exceeded cap: got %d, want %d", len(d), MaxDomainKeys)
	}
	if len(agg.connIP) != MaxConnEntries {
		t.Fatalf("connIP exceeded cap: got %d, want %d", len(agg.connIP), MaxConnEntries)
	}
	if _, evicted := agg.connIP["0"]; evicted {
		t.Fatal("expected oldest conn id 0 to be evicted")
	}
}

func TestScanAcrossTwoRotations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sing-box.log")
	w, err := logrot.NewWriter(logrot.Options{Dir: dir, MaxBytes: 220, Keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	a := NewAggregator()
	scan := func() (map[string]int, map[string]int) {
		return a.Scan(path, "2026-12-28", map[string]bool{"user": true})
	}
	line := func(text string) {
		if err := w.WriteLine([]byte(fmt.Sprintf("[42 1ms] inbound/vless[v1]: %-99s\n", text))); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	line("[user] inbound connection to previous.example:443")
	scan()
	line("inbound connection from 192.0.2.1:12345")
	for i := 1; i <= 3; i++ {
		line(fmt.Sprintf("[user] inbound connection to %d.example:443", i))
	}
	domains, sources := scan()
	if len(domains) != 3 || domains["2026-12-28|user|previous.example"] != 0 || sources["2026-12-28|user|192.0.2.1"] != 3 {
		t.Fatalf("domains=%v sources=%v", domains, sources)
	}
	if d, s := scan(); len(d)+len(s) != 0 {
		t.Fatalf("recounted %v %v", d, s)
	}
}
