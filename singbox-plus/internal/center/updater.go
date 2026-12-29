package center

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	DefaultUpdateRepo = "showcode1024/singbox-auto"
	maxUpdateBytes    = 64 * 1024 * 1024
)

var (
	sha256HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	releaseRe   = regexp.MustCompile(`^(?:center-panel-v|singbox-plus-v)([0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?)$`)
)

// Updater downloads and atomically replaces the center-panel binary from GitHub Releases
// with fail-closed SHA256SUMS verification and pre-swap --check validation.
type Updater struct {
	ExePath     string
	Repo        string
	version     string
	Dev         bool
	apiBase     string
	releaseBase string

	mu          sync.Mutex
	httpClient  *http.Client
	cachedVer   string
	cachedURL   string
	cachedSHA   string
	cachedBytes []byte
}

func newUpdater(exePath, repo, version string, dev bool) *Updater {
	if repo == "" {
		repo = DefaultUpdateRepo
	}
	u := &Updater{ExePath: exePath, Repo: repo, version: version, Dev: dev}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := checkAddrSSRF(addr, dev); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	u.httpClient = &http.Client{
		Transport: tr,
		Timeout:   120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !dev && req.URL.Scheme != "https" {
				return errors.New("redirect must use HTTPS")
			}
			return nil
		},
	}
	return u
}

func isDisallowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return true
	}
	// Reject CGNAT 100.64.0.0/10.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	return cgnat.Contains(addr)
}

func checkAddrSSRF(addr string, dev bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if dev && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return errors.New("更新地址域名解析失败")
	}
	for _, ip := range ips {
		parsed, ok := netip.AddrFromSlice(ip)
		if !ok || isDisallowedIP(parsed) {
			return errors.New("生产环境更新地址不能指向内网或本机地址")
		}
	}
	return nil
}

func (u *Updater) canWrite() bool {
	if u.ExePath == "" {
		return false
	}
	dir := filepath.Dir(u.ExePath)
	f, err := os.CreateTemp(dir, ".center-write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func (u *Updater) fetchLatestRelease(ctx context.Context) (version, tarURL, sumsURL, tarName string, err error) {
	if strings.Count(u.Repo, "/") != 1 {
		return "", "", "", "", apiErr(400, "更新仓库格式不正确")
	}
	parts := strings.Split(u.Repo, "/")
	if parts[0] == "" || parts[1] == "" {
		return "", "", "", "", apiErr(400, "更新仓库格式不正确")
	}
	apiBase := strings.TrimRight(u.apiBase, "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	releaseBase := strings.TrimRight(u.releaseBase, "/")
	if releaseBase == "" {
		releaseBase = "https://github.com"
	}
	apiURL := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=100", apiBase, url.PathEscape(parts[0]), url.PathEscape(parts[1]))
	for page := 1; page <= 10; page++ {
		releases, more, err := u.releasePage(ctx, fmt.Sprintf("%s&page=%d", apiURL, page))
		if err != nil {
			return "", "", "", "", err
		}
		for _, r := range releases {
			if r.Draft || r.Prerelease {
				continue
			}
			m := releaseRe.FindStringSubmatch(r.TagName)
			if len(m) != 2 {
				continue
			}
			version = m[1]
			tarName = fmt.Sprintf("center-panel-%s-linux-%s.tar.gz", version, runtime.GOARCH)
			hasTar, hasSums := false, false
			for _, a := range r.Assets {
				hasTar = hasTar || a.Name == tarName
				hasSums = hasSums || a.Name == "SHA256SUMS"
			}
			if !hasTar || !hasSums {
				continue
			}
			base := fmt.Sprintf("%s/%s/releases/download/%s", releaseBase, u.Repo, r.TagName)
			return version, base + "/" + tarName, base + "/SHA256SUMS", tarName, nil
		}
		if !more {
			break
		}
	}
	return "", "", "", "", apiErr(404, "未找到可用的 center-panel 发布版本")
}

type releaseInfo struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func (u *Updater) releasePage(ctx context.Context, apiURL string) ([]releaseInfo, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "center-panel/"+u.version)
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, false, apiErr(502, "连接更新源失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, false, apiErr(502, fmt.Sprintf("获取远端版本失败 (HTTP %d)", resp.StatusCode))
	}
	var releases []releaseInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&releases); err != nil {
		return nil, false, apiErr(502, "解析发布列表失败")
	}
	// Only use the pagination signal. Build subsequent URLs from the configured repo.
	return releases, len(releases) > 0 && strings.Contains(resp.Header.Get("Link"), `rel="next"`), nil
}

func (u *Updater) download(ctx context.Context, target string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "center-panel/"+u.version)
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, apiErr(502, "下载更新文件失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, apiErr(502, fmt.Sprintf("下载更新文件失败 (HTTP %d)", resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, apiErr(502, "更新文件体积异常")
	}
	return data, nil
}

// Check queries GitHub Releases and computes the target archive SHA256.
func (u *Updater) Check(ctx context.Context) (map[string]any, error) {
	if !u.mu.TryLock() {
		return nil, apiErr(409, "已有更新任务正在进行，请稍候")
	}
	defer u.mu.Unlock()
	ver, tarURL, sumsURL, tarName, err := u.fetchLatestRelease(ctx)
	if err != nil {
		return nil, err
	}
	sumsData, err := u.download(ctx, sumsURL, 1024*1024)
	if err != nil {
		return nil, err
	}
	expect := lookupSHA256(string(sumsData), tarName)
	if !sha256HexRe.MatchString(expect) {
		return nil, apiErr(502, "SHA256SUMS 缺少 "+tarName+" 校验摘要")
	}
	u.cachedVer, u.cachedURL, u.cachedSHA = ver, tarURL, strings.ToLower(expect)
	same := ver == u.version
	return map[string]any{
		"current_version": u.version,
		"remote_version":  ver,
		"has_update":      !same,
		"same_content":    same,
		"remote_sha256":   u.cachedSHA,
		"source_url":      tarURL,
		"can_write":       u.canWrite(),
	}, nil
}

// Apply downloads, SHA256-verifies, extracts, runs --check on an empty temp dir, and atomically replaces center-panel.
func (u *Updater) Apply(ctx context.Context, store *Store, actor, expectedSHA string) (map[string]any, error) {
	if !u.mu.TryLock() {
		return nil, apiErr(409, "已有更新任务正在进行，请稍候")
	}
	defer u.mu.Unlock()
	if !u.canWrite() {
		return nil, apiErr(403, "当前运行用户对程序目录无写权限")
	}
	if !sha256HexRe.MatchString(expectedSHA) || u.cachedURL == "" || subtle.ConstantTimeCompare([]byte(strings.ToLower(expectedSHA)), []byte(u.cachedSHA)) != 1 {
		return nil, apiErr(409, "请先点击「检查更新」确认最新校验摘要")
	}
	tarData, err := u.download(ctx, u.cachedURL, maxUpdateBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(tarData)
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(expectedSHA))) != 1 {
		return nil, apiErr(502, "更新包 SHA256 校验失败，已拒绝替换")
	}
	binData, err := extractBinary(tarData, "center-panel")
	if err != nil {
		return nil, apiErr(502, "解压更新包失败: "+err.Error())
	}
	tmp, err := os.CreateTemp(filepath.Dir(u.ExePath), ".center-update-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(binData); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	_ = tmp.Chmod(0o755)
	_ = tmp.Sync()
	_ = tmp.Close()

	checkDir, err := os.MkdirTemp("", "center-check-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(checkDir)
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(checkCtx, tmpPath, "--check", "--data-dir", checkDir)
	if u.Dev {
		cmd.Args = append(cmd.Args, "--dev", "--origin", "http://127.0.0.1")
	}
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || (exitErr.ExitCode() != 0 && exitErr.ExitCode() != 3) {
			return nil, apiErr(502, "新版中控自检未通过，已放弃更新")
		}
	}
	bakPath := u.ExePath + ".bak"
	if old, err := os.ReadFile(u.ExePath); err == nil {
		_ = os.WriteFile(bakPath, old, 0o755)
	}
	if err := os.Rename(tmpPath, u.ExePath); err != nil {
		return nil, err
	}
	auditLog(store.DB, actor, "center.update", fmt.Sprintf("%s → %s（sha256:%s）", u.version, u.cachedVer, actual[:12]))
	return map[string]any{"ok": true, "old_version": u.version, "new_version": u.cachedVer, "restarting": true, "backup": filepath.Base(bakPath)}, nil
}

func lookupSHA256(sumsText, filename string) string {
	for _, line := range strings.Split(sumsText, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./")
		if name == filename {
			return fields[0]
		}
	}
	return ""
}

func extractBinary(tarGz []byte, target string) ([]byte, error) {
	return extractBinaryLimit(tarGz, target, maxUpdateBytes)
}

func extractBinaryLimit(tarGz []byte, target string, maxBytes int64) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == target {
			data, err := io.ReadAll(io.LimitReader(tr, maxBytes+1))
			if err != nil {
				return nil, err
			}
			if int64(len(data)) > maxBytes {
				return nil, errors.New("binary exceeds size limit")
			}
			return data, nil
		}
	}
	return nil, errors.New("binary not found in archive")
}
