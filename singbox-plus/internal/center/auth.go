package center

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PasswordHash encodes password as pbkdf2_sha256$<rounds>$<salt>$<hex>.
func PasswordHash(password string) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt[:], PasswordIterations, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", PasswordIterations, hex.EncodeToString(salt[:]), hex.EncodeToString(key)), nil
}

// PasswordMatches verifies password against a pbkdf2_sha256 hash in constant time.
func PasswordMatches(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	rounds, err := strconv.Atoi(parts[1])
	if err != nil || rounds < 1 || rounds > 2000000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, rounds, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, expected) == 1
}

// HasAdmin reports whether at least one administrator account exists.
func (s *Store) HasAdmin() bool {
	var x int
	return s.DB.QueryRow("SELECT 1 FROM admins LIMIT 1").Scan(&x) == nil
}

// InitializeAdmin creates or resets an administrator password.
func (s *Store) InitializeAdmin(username, password string, reset bool) error {
	username, err := cleanText(username, "管理员名称", 1, 64)
	if err != nil {
		return err
	}
	if len(password) < 12 || len(password) > 256 {
		return apiErr(400, "管理员密码须为 12–256 个字符")
	}
	encoded, err := PasswordHash(password)
	if err != nil {
		return err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var exists int
	has := tx.QueryRow("SELECT 1 FROM admins WHERE username=?", username).Scan(&exists) == nil
	if has && !reset {
		return apiErr(409, "管理员已存在；更换密码请使用 --reset-admin")
	}
	if !has && reset {
		return apiErr(404, "管理员不存在")
	}
	if has {
		if _, err := tx.Exec("UPDATE admins SET password_hash=? WHERE username=?", encoded, username); err != nil {
			return err
		}
		_, _ = tx.Exec("DELETE FROM sessions WHERE username=?", username)
		auditLog(tx, "local", "admin.reset", username)
	} else {
		if _, err := tx.Exec("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)", username, encoded, time.Now().Unix()); err != nil {
			return err
		}
		auditLog(tx, "local", "admin.create", username)
	}
	return tx.Commit()
}

// Session represents an authenticated admin session.
type Session struct {
	Username  string `json:"username"`
	CSRF      string `json:"csrf"`
	ExpiresAt int64  `json:"expires_at"`
}

// Login authenticates an admin and creates a new session token.
func (s *Store) Login(username, password string) (token string, resp map[string]any, err error) {
	var stored string
	err = s.DB.QueryRow("SELECT password_hash FROM admins WHERE username=?", username).Scan(&stored)
	ok := false
	if err == nil {
		ok = PasswordMatches(password, stored)
	} else {
		dummy := fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", PasswordIterations, strings.Repeat("0", 32), strings.Repeat("0", 64))
		PasswordMatches(password, dummy)
	}
	if !ok {
		return "", nil, apiErr(401, "账号或密码不正确")
	}
	token = randomToken()
	csrf := randomToken()
	nowSec := time.Now().Unix()
	tx, err := s.DB.Begin()
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var cur string
	if err := tx.QueryRow("SELECT password_hash FROM admins WHERE username=?", username).Scan(&cur); err != nil || subtle.ConstantTimeCompare([]byte(cur), []byte(stored)) != 1 {
		return "", nil, apiErr(401, "密码刚刚发生变化，请重新登录")
	}
	_, _ = tx.Exec("DELETE FROM sessions WHERE expires_at<=?", nowSec)
	_, _ = tx.Exec("DELETE FROM sessions WHERE username=? AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE username=? ORDER BY created_at DESC LIMIT 9)", username, username)
	if _, err := tx.Exec("INSERT INTO sessions(token_hash,username,csrf,created_at,expires_at) VALUES(?,?,?,?,?)", sha256Hex(token), username, csrf, nowSec, nowSec+SessionSeconds); err != nil {
		return "", nil, err
	}
	auditLog(tx, username, "login", "网页登录")
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	return token, map[string]any{"username": username, "csrf": csrf, "version": s.Version}, nil
}

// GetSession resolves a cookie token into an active session.
func (s *Store) GetSession(token string) (*Session, error) {
	if !tokenRe.MatchString(token) {
		return nil, apiErr(401, "请先登录")
	}
	var sess Session
	err := s.DB.QueryRow("SELECT username,csrf,expires_at FROM sessions WHERE token_hash=?", sha256Hex(token)).Scan(&sess.Username, &sess.CSRF, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) || err != nil || sess.ExpiresAt <= time.Now().Unix() {
		return nil, apiErr(401, "登录已过期，请重新登录")
	}
	return &sess, nil
}

// Logout removes a session token.
func (s *Store) Logout(token string) {
	if token != "" {
		_, _ = s.DB.Exec("DELETE FROM sessions WHERE token_hash=?", sha256Hex(token))
	}
}

// ChangePassword updates an administrator password and revokes all sessions.
func (s *Store) ChangePassword(username, oldPass, newPass string) error {
	if len(newPass) < 12 || len(newPass) > 256 {
		return apiErr(400, "管理员密码须为 12–256 个字符")
	}
	var stored string
	if err := s.DB.QueryRow("SELECT password_hash FROM admins WHERE username=?", username).Scan(&stored); err != nil || !PasswordMatches(oldPass, stored) {
		return apiErr(403, "当前密码不正确")
	}
	encoded, err := PasswordHash(newPass)
	if err != nil {
		return err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec("UPDATE admins SET password_hash=? WHERE username=? AND password_hash=?", encoded, username, stored)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apiErr(409, "密码已被其他操作修改，请重新登录")
	}
	_, _ = tx.Exec("DELETE FROM sessions WHERE username=?", username)
	auditLog(tx, username, "admin.password", "修改密码并注销全部会话")
	return tx.Commit()
}

// RateLimiter bounds per-IP request rate and repeated authentication failures.
type RateLimiter struct {
	mu       sync.Mutex
	hits     map[string][]time.Time
	failures map[string][]time.Time
}

func newRateLimiter() *RateLimiter {
	return &RateLimiter{
		hits:     make(map[string][]time.Time),
		failures: make(map[string][]time.Time),
	}
}

func (r *RateLimiter) check(key, ip string) error {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	hits := pruneTimes(r.hits[ip], now.Add(-time.Minute))
	if len(hits) >= 30 {
		r.hits[ip] = hits
		return apiErr(429, "请求过于频繁，请一分钟后重试")
	}
	r.hits[ip] = append(hits, now)
	if len(r.hits) > 5000 {
		for k, v := range r.hits {
			if p := pruneTimes(v, now.Add(-time.Minute)); len(p) == 0 {
				delete(r.hits, k)
			} else {
				r.hits[k] = p
			}
		}
	}
	fails := pruneTimes(r.failures[key], now.Add(-15*time.Minute))
	r.failures[key] = fails
	if len(fails) >= 8 {
		return apiErr(429, "失败次数过多，请 15 分钟后重试")
	}
	return nil
}

func (r *RateLimiter) fail(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures[key] = append(r.failures[key], time.Now())
}

func (r *RateLimiter) success(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.failures, key)
}

func pruneTimes(items []time.Time, cutoff time.Time) []time.Time {
	out := items[:0]
	for _, t := range items {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}
