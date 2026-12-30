// Package center implements the standalone Go control plane backed by SQLite
// (modernc.org/sqlite) and embedded static web assets.
package center

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	// Version is the fallback for builds without an injected main.Version.
	Version = "2026.12.31.6"

	TrafficRetentionDays        = 180
	DefaultActivityRetentionDay = 30
	OnlineSeconds               = 150
	MaxChartDays                = 90
	PasswordIterations          = 600000
	SessionSeconds              = 7 * 24 * 3600
	CookieName                  = "center_session"
	DefaultNodeNameTemplate     = "{{server}} · {{inbound}}"
	DefaultClashTemplate        = "mixed-port: 7890\nallow-lan: false\nmode: rule\nipv6: true\nlog-level: info\nproxies:\n{{proxies}}\nproxy-groups:\n  - name: {{group_name}}\n    type: select\n    proxies:\n      - DIRECT\n      {{proxy_names_yaml}}\nrules:\n  - GEOIP,LAN,DIRECT,no-resolve\n  - GEOIP,CN,DIRECT\n{{rules}}\n"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS admins(
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'unjoined',
    token_hash TEXT UNIQUE,
    join_hash TEXT UNIQUE,
    join_expires INTEGER NOT NULL DEFAULT 0,
    hostname TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    inbounds TEXT NOT NULL DEFAULT '[]',
    revision INTEGER NOT NULL DEFAULT 0,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    desired_hash TEXT NOT NULL DEFAULT '',
    last_report_id TEXT NOT NULL DEFAULT '',
    last_seen INTEGER NOT NULL DEFAULT 0,
    service_running INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    uuid TEXT NOT NULL,
    tuic_pass TEXT NOT NULL,
    ss2022_pass TEXT NOT NULL,
    snell_userkey TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    quota_bytes INTEGER NOT NULL DEFAULT 0,
    quota_period TEXT NOT NULL DEFAULT 'monthly',
    subscription_token TEXT NOT NULL UNIQUE,
    subscription_name TEXT NOT NULL DEFAULT 'plzquick',
    subscription_enabled INTEGER NOT NULL DEFAULT 1,
    subscription_expires_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS assignments(
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY(user_id, node_id)
);
CREATE INDEX IF NOT EXISTS assignments_node ON assignments(node_id);

CREATE TABLE IF NOT EXISTS traffic_daily(
    date TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    up INTEGER NOT NULL DEFAULT 0,
    down INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(date, node_id, user_id)
);
CREATE INDEX IF NOT EXISTS traffic_daily_user_date ON traffic_daily(user_id, date);
CREATE INDEX IF NOT EXISTS traffic_daily_date ON traffic_daily(date);

-- Kept independently of the daily retention window. Bootstrap once from
-- surviving v2 history before any maintenance or new reports can run.
CREATE TABLE IF NOT EXISTS traffic_total(
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    up INTEGER NOT NULL,
    down INTEGER NOT NULL,
    PRIMARY KEY(node_id, user_id)
);
INSERT INTO traffic_total(node_id,user_id,up,down)
SELECT node_id,user_id,SUM(up),SUM(down) FROM traffic_daily
WHERE NOT EXISTS (SELECT 1 FROM traffic_total)
GROUP BY node_id,user_id;

CREATE TABLE IF NOT EXISTS activity_daily(
    date TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(date, node_id, user_id, kind, value)
);
CREATE INDEX IF NOT EXISTS activity_daily_date ON activity_daily(date);
CREATE INDEX IF NOT EXISTS activity_daily_user_kind ON activity_daily(user_id, kind, date);

CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
`

var (
	dateRe  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32,256}$`)
)

// APIError carries an HTTP status code, machine-readable code, and user-facing message.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Message }

func apiErr(status int, msg string, code ...string) error {
	c := ""
	if len(code) > 0 {
		c = code[0]
	}
	return &APIError{Status: status, Code: c, Message: msg}
}

// Store wraps the center SQLite database.
type Store struct {
	Dir     string
	Path    string
	DB      *sql.DB
	Version string

	maintMu   sync.Mutex
	lastMaint time.Time
}

// OpenStore initializes the SQLite database directory and schema.
func OpenStore(dir string) (*Store, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(abs, 0o700)
	dbPath := filepath.Join(abs, "center.db")
	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(10000)&_pragma=synchronous(FULL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, err
	}
	defaults := [][2]string{
		{"timezone_offset", "480"},
		{"activity_retention_days", fmt.Sprintf("%d", DefaultActivityRetentionDay)},
		{"clash_template", DefaultClashTemplate},
		{"node_name_template", DefaultNodeNameTemplate},
	}
	for _, kv := range defaults {
		if _, err := db.Exec("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", kv[0], kv[1]); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	_ = os.Chmod(dbPath, 0o600)
	return &Store{Dir: abs, Path: dbPath, DB: db, Version: Version}, nil
}

// Close closes the underlying SQLite handle.
func (s *Store) Close() error {
	if s == nil || s.DB == nil {
		return nil
	}
	return s.DB.Close()
}

// Check verifies SQLite integrity and whether at least one administrator exists.
func (s *Store) Check() (hasAdmin bool, err error) {
	var ok string
	if err := s.DB.QueryRow("PRAGMA quick_check").Scan(&ok); err != nil || ok != "ok" {
		if err == nil {
			err = fmt.Errorf("quick_check failed: %s", ok)
		}
		return false, err
	}
	var fk int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&fk); err != nil {
		return false, err
	}
	if fk != 0 {
		return false, errors.New("foreign key check failed")
	}
	return s.HasAdmin(), nil
}

type querier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
	Exec(query string, args ...any) (sql.Result, error)
}

func (s *Store) tzOffset(q querier) int {
	var raw string
	if err := q.QueryRow("SELECT value FROM settings WHERE key='timezone_offset'").Scan(&raw); err != nil {
		return 480
	}
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
		return 480
	}
	return n
}

func (s *Store) activityRetention(q querier) int {
	var raw string
	if err := q.QueryRow("SELECT value FROM settings WHERE key='activity_retention_days'").Scan(&raw); err != nil {
		return DefaultActivityRetentionDay
	}
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil || n < 1 {
		return DefaultActivityRetentionDay
	}
	if n > 90 {
		return 90
	}
	return n
}

func nowDate(offsetMin int) time.Time {
	loc := time.FixedZone("panel", offsetMin*60)
	t := time.Now().In(loc)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
}

func auditLog(q querier, actor, action, detail string) {
	if len(actor) > 80 {
		actor = actor[:80]
	}
	if len(detail) > 1000 {
		detail = detail[:1000]
	}
	_, _ = q.Exec("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)", time.Now().Unix(), actor, action, detail)
}

// Maintain prunes expired sessions, aged traffic/activity rows, and excess audit entries.
func (s *Store) Maintain(force bool) {
	s.maintMu.Lock()
	if !force && time.Since(s.lastMaint) < 10*time.Minute {
		s.maintMu.Unlock()
		return
	}
	s.lastMaint = time.Now()
	s.maintMu.Unlock()

	tx, err := s.DB.Begin()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	offset := s.tzOffset(tx)
	today := nowDate(offset)
	trafficCutoff := today.AddDate(0, 0, -TrafficRetentionDays).Format("2006-01-02")
	actDays := s.activityRetention(tx)
	actCutoff := today.AddDate(0, 0, -actDays).Format("2006-01-02")
	_, _ = tx.Exec("DELETE FROM sessions WHERE expires_at<=?", time.Now().Unix())
	_, _ = tx.Exec("DELETE FROM traffic_daily WHERE date<?", trafficCutoff)
	_, _ = tx.Exec("DELETE FROM activity_daily WHERE date<?", actCutoff)
	_, _ = tx.Exec("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 10000)")
	_ = tx.Commit()
}

// Backup exports a consistent SQLite snapshot without active sessions.
func (s *Store) Backup() (string, error) {
	f, err := os.CreateTemp(s.Dir, "center-backup-*.db")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	_ = f.Close()
	_ = os.Remove(tmpPath)

	escaped := strings.ReplaceAll(tmpPath, "'", "''")
	if _, err := s.DB.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	bDB, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	_, err = bDB.Exec("DELETE FROM sessions")
	_ = bDB.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	_ = os.Chmod(tmpPath, 0o600)
	return tmpPath, nil
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func randomID(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func randomToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64URL(b[:])
}

func base64URL(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	out := make([]byte, 0, (len(b)*4+2)/3)
	var acc uint32
	bits := 0
	for _, x := range b {
		acc = (acc << 8) | uint32(x)
		bits += 8
		for bits >= 6 {
			bits -= 6
			out = append(out, enc[(acc>>bits)&63])
		}
	}
	if bits > 0 {
		out = append(out, enc[(acc<<(6-bits))&63])
	}
	return string(out)
}

func cleanText(raw string, label string, minLen, maxLen int) (string, error) {
	v := strings.TrimSpace(raw)
	n := len([]rune(v))
	if n < minLen || n > maxLen {
		return "", apiErr(400, label+" 长度不合法")
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 32 || v[i] == 127 {
			return "", apiErr(400, label+" 含非法字符")
		}
	}
	return v, nil
}

func cleanError(raw string) string {
	if len(raw) > 3000 {
		raw = raw[:3000]
	}
	joined := strings.Join(strings.Fields(raw), " ")
	r := []rune(joined)
	if len(r) > 1500 {
		return string(r[:1500])
	}
	return joined
}

func canonicalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
