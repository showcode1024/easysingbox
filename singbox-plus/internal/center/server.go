package center

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
)

//go:embed static/*
var staticFS embed.FS

var (
	subPathRe        = regexp.MustCompile(`^/sub/([A-Za-z0-9_-]{32,256})(?:/(clash|v2ray))?/?$`)
	userPathRe       = regexp.MustCompile(`^/api/admin/users/(u_[0-9a-f]{32})$`)
	userSubPathRe    = regexp.MustCompile(`^/api/admin/users/(u_[0-9a-f]{32})/subscription$`)
	nodePathRe       = regexp.MustCompile(`^/api/admin/nodes/(n_[0-9a-f]{32})$`)
	nodeActionPathRe = regexp.MustCompile(`^/api/admin/nodes/(n_[0-9a-f]{32})/(revoke|restore|join-code|users)$`)
)

// Server serves the center-panel web UI, admin API, subscriptions, and protocol v2 agent endpoints.
type Server struct {
	Store            *Store
	Origin           string
	PublicHost       string
	Dev              bool
	Instance         string
	Updater          *Updater
	OnRestartRequest func()

	loginLimiter  *RateLimiter
	publicLimiter *RateLimiter
	pwSlots       chan struct{}
	restartMu     sync.Mutex
	restarting    bool
}

// NewServer constructs a configured HTTP Server.
func NewServer(store *Store, origin string, dev bool, updateRepo string) (*Server, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid origin URL")
	}
	exe, _ := os.Executable()
	return &Server{
		Store:         store,
		Origin:        strings.TrimRight(origin, "/"),
		PublicHost:    strings.ToLower(u.Host),
		Dev:           dev,
		Instance:      randomID(""),
		Updater:       newUpdater(exe, updateRepo, store.Version, dev),
		loginLimiter:  newRateLimiter(),
		publicLimiter: newRateLimiter(),
		pwSlots:       make(chan struct{}, 2),
	}, nil
}

// ServeHTTP handles every request with strict Host/Origin/CSRF checks and security headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.setSecurityHeaders(w)
	if len(r.URL.RequestURI()) > 2048 || strings.Contains(r.URL.Path, `\`) {
		s.writeJSON(w, 400, map[string]any{"error": "请求路径不合法", "code": ""})
		return
	}
	reqHost := strings.ToLower(r.Host)
	if reqHost != s.PublicHost && !(r.URL.Path == "/healthz" && isLocalHealthHost(reqHost)) {
		s.writeJSON(w, 400, map[string]any{"error": "域名不匹配，请使用已配置的中控域名访问", "code": ""})
		return
	}

	if err := s.dispatch(w, r); err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			if ae.Status == 429 {
				w.Header().Set("Retry-After", "60")
			}
			s.writeJSON(w, ae.Status, map[string]any{"error": ae.Message, "code": ae.Code})
			return
		}
		s.writeJSON(w, 500, map[string]any{"error": "服务暂时异常", "code": ""})
	}
}

func (s *Server) setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, private")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if !s.Dev {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) serveStatic(w http.ResponseWriter, name, ct string) error {
	b, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		return apiErr(404, "资源不存在")
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(200)
	_, _ = w.Write(b)
	return nil
}

func (s *Server) readJSON(r *http.Request, dst any) error {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "application/json" {
		return apiErr(415, "请使用 application/json")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(paths.DefaultMaxBody)+1))
	if err != nil {
		return apiErr(400, "读取请求体失败")
	}
	if len(raw) > paths.DefaultMaxBody {
		return apiErr(413, "请求体过大")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return apiErr(400, "JSON 格式不正确")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return apiErr(400, "JSON 格式不正确")
	}
	return nil
}

func (s *Server) bearerToken(r *http.Request) (string, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", apiErr(401, "缺少节点令牌", "auth_invalid")
	}
	return strings.TrimPrefix(auth, "Bearer "), nil
}

func (s *Server) cookieToken(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) setCookie(w http.ResponseWriter, token string, clear bool) {
	maxAge := SessionSeconds
	if clear {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   !s.Dev,
	})
}

func (s *Server) requireOrigin(r *http.Request) error {
	if r.Header.Get("Origin") != s.Origin {
		return apiErr(403, "请求来源不匹配，请刷新页面后重试")
	}
	return nil
}

func (s *Server) requireAdmin(r *http.Request, mutate bool) (*Session, error) {
	sess, err := s.Store.GetSession(s.cookieToken(r))
	if err != nil {
		return nil, err
	}
	if mutate {
		if err := s.requireOrigin(r); err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
			return nil, apiErr(403, "页面校验已失效，请刷新页面后重试")
		}
	}
	return sess, nil
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return host
	}
	// Trust one local reverse proxy. Only the final hop appended by that
	// proxy is authoritative, including when there are several header lines.
	forwarded := r.Header.Values("X-Forwarded-For")
	candidate := r.Header.Get("X-Real-IP")
	if len(forwarded) > 0 {
		last := forwarded[len(forwarded)-1]
		candidate = last[strings.LastIndexByte(last, ',')+1:]
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(candidate)); err == nil && ip.Zone() == "" {
		return ip.Unmap().String()
	}
	return host
}

func isLocalHealthHost(hostHeader string) bool {
	h := hostHeader
	if parsedHost, _, err := net.SplitHostPort(hostHeader); err == nil {
		h = parsedHost
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) error {
	path := r.URL.Path
	method := r.Method

	if method == http.MethodGet || method == http.MethodHead {
		switch path {
		case "/healthz":
			s.writeJSON(w, 200, map[string]any{"ok": true, "version": s.Store.Version, "instance": s.Instance})
			return nil
		case "/", "/login":
			return s.serveStatic(w, "index.html", "text/html; charset=utf-8")
		case "/assets/app.css":
			return s.serveStatic(w, "app.css", "text/css; charset=utf-8")
		case "/assets/app.js":
			return s.serveStatic(w, "app.js", "text/javascript; charset=utf-8")
		case "/favicon.svg":
			return s.serveStatic(w, "icon.svg", "image/svg+xml")
		case "/favicon.ico":
			return s.serveStatic(w, "icon.ico", "image/x-icon")
		}
		if m := subPathRe.FindStringSubmatch(path); len(m) == 3 {
			ip := s.clientIP(r)
			if err := s.publicLimiter.check("sub|"+ip, ip); err != nil {
				return err
			}
			kind := m[2]
			if qf := r.URL.Query().Get("format"); qf != "" {
				if kind != "" && qf != kind {
					return apiErr(400, "请只指定一种订阅格式")
				}
				kind = qf
			}
			body, ct, hdrs, err := s.Store.RenderSubscription(m[1], kind, r.Header.Get("User-Agent"), r.Header.Get("Accept"))
			if err != nil {
				return err
			}
			for k, v := range hdrs {
				w.Header().Set(k, v)
			}
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(200)
			if method != http.MethodHead {
				_, _ = w.Write(body)
			}
			return nil
		}
		sess, err := s.requireAdmin(r, false)
		if err != nil {
			return err
		}
		return s.dispatchAdminGET(w, r, sess)
	}

	// Mutating / RPC endpoints.
	if method == http.MethodPost && path == "/api/auth/login" {
		if err := s.requireOrigin(r); err != nil {
			return err
		}
		var data struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := s.readJSON(r, &data); err != nil {
			return err
		}
		user, err := cleanText(data.Username, "管理员名称", 1, 64)
		if err != nil || len(data.Password) < 1 || len(data.Password) > 256 {
			return apiErr(400, "请输入有效账号和密码")
		}
		ip := s.clientIP(r)
		key := ip + "|" + strings.ToLower(user)
		if err := s.loginLimiter.check(key, ip); err != nil {
			return err
		}
		select {
		case s.pwSlots <- struct{}{}:
			defer func() { <-s.pwSlots }()
		default:
			return apiErr(429, "正在处理其他登录请求，请稍后重试")
		}
		tok, val, err := s.Store.Login(user, data.Password)
		if err != nil {
			s.loginLimiter.fail(key)
			return err
		}
		s.loginLimiter.success(key)
		s.setCookie(w, tok, false)
		s.writeJSON(w, 200, val)
		return nil
	}

	if method == http.MethodPost && path == "/api/agent/join" {
		ip := s.clientIP(r)
		if err := s.publicLimiter.check("agent_enroll|"+ip, ip); err != nil {
			return err
		}
		var req model.JoinRequest
		if err := s.readJSON(r, &req); err != nil {
			return err
		}
		resp, err := s.Store.Join(req)
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, resp)
		return nil
	}

	if method == http.MethodPost && path == "/api/agent/sync" {
		tok, err := s.bearerToken(r)
		if err != nil {
			return err
		}
		var req model.SyncRequest
		if err := s.readJSON(r, &req); err != nil {
			return err
		}
		resp, err := s.Store.Sync(req, tok)
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, resp)
		return nil
	}

	sess, err := s.requireAdmin(r, true)
	if err != nil {
		return err
	}
	return s.dispatchAdminMutate(w, r, sess)
}

func (s *Server) dispatchAdminGET(w http.ResponseWriter, r *http.Request, sess *Session) error {
	p := r.URL.Path
	q := r.URL.Query()
	switch p {
	case "/api/admin/session":
		s.writeJSON(w, 200, map[string]any{"username": sess.Username, "csrf": sess.CSRF, "version": s.Store.Version, "origin": s.Origin})
	case "/api/admin/overview":
		v, err := s.Store.Overview()
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/users":
		v, err := s.Store.ListUsers(q.Get("month"))
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/nodes":
		v, err := s.Store.ListNodes()
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/subscriptions":
		v, err := s.Store.ListSubscriptions()
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/activity":
		days := 7
		if raw := q.Get("days"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 90 {
				return apiErr(400, "时间范围不合法")
			}
			days = n
		}
		v, err := s.Store.Activity(q.Get("user_id"), q.Get("node_id"), q.Get("q"), days)
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/logs":
		v, err := s.Store.Logs()
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/settings":
		v, err := s.Store.Settings()
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/update/check":
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(35 * time.Second))
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		v, err := s.Updater.Check(ctx)
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/traffic":
		days := 30
		if raw := q.Get("days"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > MaxChartDays {
				return apiErr(400, "日期范围不合法")
			}
			days = n
		}
		v, err := s.Store.Traffic(q.Get("user_id"), q.Get("node_id"), days, q.Get("month"))
		if err != nil {
			return err
		}
		s.writeJSON(w, 200, v)
	case "/api/admin/backup":
		bakPath, err := s.Store.Backup()
		if err != nil {
			return err
		}
		defer os.Remove(bakPath)
		f, err := os.Open(bakPath)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		auditLog(s.Store.DB, sess.Username, "center.backup", "导出数据库备份")
		name := fmt.Sprintf("center-panel-backup-%s.db", time.Now().UTC().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		w.WriteHeader(200)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, f)
		}
	default:
		if m := userPathRe.FindStringSubmatch(p); len(m) == 2 {
			v, err := s.Store.UserDetail(m[1])
			if err != nil {
				return err
			}
			s.writeJSON(w, 200, v)
			return nil
		}
		if m := userSubPathRe.FindStringSubmatch(p); len(m) == 2 {
			v, err := s.Store.SubscriptionInfo(m[1], sess.Username, false, nil)
			if err != nil {
				return err
			}
			s.writeJSON(w, 200, v)
			return nil
		}
		return apiErr(404, "接口不存在")
	}
	return nil
}

func (s *Server) dispatchAdminMutate(w http.ResponseWriter, r *http.Request, sess *Session) error {
	p := r.URL.Path
	method := r.Method
	actor := sess.Username
	var data map[string]any
	if err := s.readJSON(r, &data); err != nil {
		return err
	}

	switch {
	case method == http.MethodPost && p == "/api/auth/logout":
		s.Store.Logout(s.cookieToken(r))
		s.setCookie(w, "", true)
		s.writeJSON(w, 200, map[string]any{"ok": true})
	case method == http.MethodPost && p == "/api/admin/password":
		oldPass, _ := data["old_password"].(string)
		newPass, _ := data["new_password"].(string)
		if err := s.Store.ChangePassword(actor, oldPass, newPass); err != nil {
			return err
		}
		s.setCookie(w, "", true)
		s.writeJSON(w, 200, map[string]any{"ok": true})
	case method == http.MethodPost && p == "/api/admin/settings":
		if err := s.Store.SaveSettings(data, actor); err != nil {
			return err
		}
		s.writeJSON(w, 200, map[string]any{"ok": true})
	case method == http.MethodPost && p == "/api/admin/update/apply":
		sha, _ := data["expected_sha256"].(string)
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(125 * time.Second))
		ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		v, err := s.Updater.Apply(ctx, s.Store, actor, sha)
		if err != nil {
			return err
		}
		v["instance"] = s.Instance
		s.writeJSON(w, 200, v)
		s.restartMu.Lock()
		if !s.restarting && s.OnRestartRequest != nil {
			s.restarting = true
			go func() {
				time.Sleep(400 * time.Millisecond)
				s.OnRestartRequest()
			}()
		}
		s.restartMu.Unlock()
	case method == http.MethodPost && p == "/api/admin/nodes":
		name, _ := data["name"].(string)
		v, err := s.Store.CreateNode(name, actor)
		if err != nil {
			return err
		}
		s.writeJSON(w, 201, v)
	case method == http.MethodPost && p == "/api/admin/users":
		v, err := s.Store.SaveUser(data, actor, "")
		if err != nil {
			return err
		}
		s.writeJSON(w, 201, v)
	default:
		if m := nodePathRe.FindStringSubmatch(p); len(m) == 2 {
			if method == http.MethodPost {
				name, _ := data["name"].(string)
				v, err := s.Store.RenameNode(m[1], name, actor)
				if err != nil {
					return err
				}
				s.writeJSON(w, 200, v)
				return nil
			}
			if method == http.MethodDelete {
				if err := s.Store.DeleteNode(m[1], actor); err != nil {
					return err
				}
				s.writeJSON(w, 200, map[string]any{"ok": true, "status": "deleted"})
				return nil
			}
		}
		if m := nodeActionPathRe.FindStringSubmatch(p); len(m) == 3 && method == http.MethodPost {
			switch m[2] {
			case "revoke":
				if err := s.Store.RevokeNode(m[1], actor); err != nil {
					return err
				}
				s.writeJSON(w, 200, map[string]any{"ok": true, "status": "detached"})
			case "restore":
				if err := s.Store.RestoreNode(m[1], actor); err != nil {
					return err
				}
				s.writeJSON(w, 200, map[string]any{"ok": true, "status": "detached"})
			case "join-code":
				v, err := s.Store.ReissueJoin(m[1], actor)
				if err != nil {
					return err
				}
				s.writeJSON(w, 200, v)
			case "users":
				arr, ok := data["user_ids"].([]any)
				if !ok {
					return apiErr(400, "授权用户列表格式不正确")
				}
				v, err := s.Store.SetNodeUsers(m[1], arr, actor)
				if err != nil {
					return err
				}
				s.writeJSON(w, 200, v)
			}
			return nil
		}
		if m := userSubPathRe.FindStringSubmatch(p); len(m) == 2 && method == http.MethodPost {
			reset, _ := data["reset"].(bool)
			v, err := s.Store.SubscriptionInfo(m[1], actor, reset, data)
			if err != nil {
				return err
			}
			s.writeJSON(w, 200, v)
			return nil
		}
		if m := userPathRe.FindStringSubmatch(p); len(m) == 2 {
			if method == http.MethodPost {
				v, err := s.Store.SaveUser(data, actor, m[1])
				if err != nil {
					return err
				}
				s.writeJSON(w, 200, v)
				return nil
			}
			if method == http.MethodDelete {
				if err := s.Store.DeleteUser(m[1], actor); err != nil {
					return err
				}
				s.writeJSON(w, 200, map[string]any{"ok": true})
				return nil
			}
		}
		return apiErr(404, "接口不存在")
	}
	return nil
}
