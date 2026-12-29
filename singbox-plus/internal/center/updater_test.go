package center

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeTestTarGz(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{Name: "pkg/" + name, Mode: 0o755, Size: int64(len(payload)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUpdaterMalformedRepoReturns400NoPanic(t *testing.T) {
	for _, repo := range []string{"invalid", "/name", "owner/", "a/b/c"} {
		u := newUpdater(filepath.Join(t.TempDir(), "center-panel"), repo, "1.0.0", true)
		_, err := u.Check(context.Background())
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != 400 {
			t.Fatalf("repo=%q: got err=%v, want APIError 400", repo, err)
		}
	}
}

func TestUpdaterCheckMatchesBothTagPrefixesAndSHA256(t *testing.T) {
	exeDir := t.TempDir()
	exePath := filepath.Join(exeDir, "center-panel")
	if err := os.WriteFile(exePath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	tarName := fmt.Sprintf("center-panel-1.2.3-linux-%s.tar.gz", runtime.GOARCH)
	archive := makeTestTarGz(t, "center-panel", []byte("fake-binary"))
	sum := sha256.Sum256(archive)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "center-panel-v9.9.9", "draft": true, "assets": []map[string]string{{"name": "SHA256SUMS"}}},
				{"tag_name": "singbox-plus-v2.0.0", "assets": []map[string]string{{"name": "other.tar.gz"}}},
				{"tag_name": "singbox-plus-v1.2.3", "assets": []map[string]string{{"name": tarName}, {"name": "SHA256SUMS"}}},
			})
		case "/owner/repo/releases/download/singbox-plus-v1.2.3/SHA256SUMS":
			fmt.Fprintf(w, "%s  ./%s\n", strings.ToUpper(sumHex), tarName)
		case "/owner/repo/releases/download/singbox-plus-v1.2.3/" + tarName:
			_, _ = w.Write(bytes.Repeat([]byte("bad"), 4))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := newUpdater(exePath, "owner/repo", "1.0.0", true)
	u.apiBase = srv.URL
	u.releaseBase = srv.URL

	info, err := u.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if info["current_version"] != "1.0.0" || info["has_update"] != true || info["remote_version"] != "1.2.3" || info["remote_sha256"] != sumHex {
		t.Fatalf("unexpected check result: %#v", info)
	}

	// Mismatched expected SHA must return 409 before downloading.
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var ae *APIError
	if _, err := u.Apply(context.Background(), store, "admin", strings.Repeat("0", 64)); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("Apply wrong expected sha: got %v, want 409", err)
	}
	// Corrupted archive bytes must fail SHA256 verification with 502.
	if _, err := u.Apply(context.Background(), store, "admin", sumHex); !errors.As(err, &ae) || ae.Status != 502 {
		t.Fatalf("Apply corrupted archive: got %v, want 502", err)
	}
}

func TestUpdateUsesRunningVersionAcrossPages(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.Version = "0.2.2"
	panel, err := NewServer(store, "http://127.0.0.1", true, "owner/repo")
	if err != nil {
		t.Fatal(err)
	}
	tarName := fmt.Sprintf("center-panel-0.2.2-linux-%s.tar.gz", runtime.GOARCH)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "center-panel/0.2.2" {
			t.Errorf("wrong User-Agent: %s", r.UserAgent())
		}
		if r.URL.Path == "/repos/owner/repo/releases" && r.URL.Query().Get("per_page") != "100" {
			t.Errorf("wrong per_page: %s", r.URL.Query().Get("per_page"))
		}
		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("Link", `<https://example.invalid/?page=2>; rel="next"`)
			fmt.Fprint(w, `[{"tag_name":"v1.14.11"},{"tag_name":"singbox-plus-v0.2.3","assets":[]}]`)
		case "2":
			fmt.Fprintf(w, `[{"tag_name":"singbox-plus-v0.2.2","assets":[{"name":%q},{"name":"SHA256SUMS"}]}]`, tarName)
		default:
			fmt.Fprintf(w, "%s  %s\n", strings.Repeat("a", 64), tarName)
		}
	}))
	defer srv.Close()
	u := panel.Updater
	u.ExePath = filepath.Join(t.TempDir(), "center-panel")
	u.apiBase, u.releaseBase = srv.URL, srv.URL
	info, err := u.Check(context.Background())
	if err != nil || info["current_version"] != store.Version || info["has_update"] != false || info["same_content"] != true {
		t.Fatalf("check=%v err=%v", info, err)
	}

	pages := 0
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		w.Header().Set("Link", `<https://example.invalid/?page=next>; rel="next"`)
		fmt.Fprint(w, `[{"tag_name":"v1.14.11"}]`)
	}))
	defer loopSrv.Close()
	u.apiBase = loopSrv.URL
	var ae *APIError
	if _, err := u.Check(context.Background()); !errors.As(err, &ae) || ae.Status != 404 || pages != 10 {
		t.Fatalf("unbounded pagination: pages=%d err=%v", pages, err)
	}
}

func TestExtractBinaryLimitRejectsOversize(t *testing.T) {
	tarGz := makeTestTarGz(t, "center-panel", []byte("0123456789ABCDEF"))
	got, err := extractBinaryLimit(tarGz, "center-panel", 16)
	if err != nil || len(got) != 16 {
		t.Fatalf("exact limit failed: len=%d err=%v", len(got), err)
	}
	if _, err := extractBinaryLimit(tarGz, "center-panel", 15); err == nil {
		t.Fatal("expected error when binary exceeds limit")
	}
}

func TestServerCookieClearAndStrictJSON(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv, err := NewServer(store, "http://127.0.0.1:8099", true, "owner/repo")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.setCookie(rec, "session", false)
	if got := rec.Result().Cookies()[0].MaxAge; got != 7*24*3600 {
		t.Fatalf("session lifetime = %d", got)
	}
	rec = httptest.NewRecorder()
	srv.setCookie(rec, "", true)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge != -1 {
		t.Fatalf("expected clearing cookie with MaxAge=-1 (emits Max-Age=0), got %#v", cookies)
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("Set-Cookie missing Max-Age=0: %q", rec.Header().Get("Set-Cookie"))
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"a":1} {"b":2}`))
	req.Header.Set("Content-Type", "application/json")
	var dst map[string]any
	var ae *APIError
	if err := srv.readJSON(req, &dst); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("trailing JSON token should fail with 400, got %v", err)
	}
}
