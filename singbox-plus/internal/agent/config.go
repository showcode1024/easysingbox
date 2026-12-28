package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

const (
	// DefaultSyncInterval is the combined sample + sync cadence.
	DefaultSyncInterval = 60 * time.Second
	maxConfigBytes      = 256 * 1024
	maxStateBytes       = 8 * 1024 * 1024
)

var (
	uuidAnyRe = regexp.MustCompile(`[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`)
	bearerRe  = regexp.MustCompile(`(?i)bearer\s+\S+`)
)

// DefaultConfigPath returns the default agent config path (honoring TEST_ROOT).
func DefaultConfigPath() string { return paths.AgentConfig() }

// DefaultStatePath returns the default sing-box state.db path.
func DefaultStatePath() string { return paths.StateFile() }

// DefaultAgentStatePath returns the default agent state.json path.
func DefaultAgentStatePath() string { return paths.AgentState() }

func resolveStatePath(cfg *model.AgentConfig) string {
	if cfg != nil && cfg.StatePath != "" {
		return cfg.StatePath
	}
	return DefaultStatePath()
}

func resolveAgentStatePath(cfg *model.AgentConfig) string {
	if cfg != nil && cfg.StateStore != "" {
		return cfg.StateStore
	}
	return DefaultAgentStatePath()
}

// ValidateOrigin validates a center URL origin. Production requires HTTPS;
// allowLoopbackHTTP permits HTTP strictly on loopback hosts for tests.
func ValidateOrigin(raw string, allowLoopbackHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("中控地址无效")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("中控地址必须是完整来源 URL，不能包含路径或参数")
	}
	host := strings.ToLower(parsed.Hostname())
	switch parsed.Scheme {
	case "https":
	case "http":
		if !allowLoopbackHTTP || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
			return "", errors.New("中控地址必须使用 HTTPS")
		}
	default:
		return "", errors.New("中控地址必须使用 HTTPS")
	}
	return strings.TrimRight(parsed.Scheme+"://"+parsed.Host, "/"), nil
}

// LoadConfig reads AgentConfig from path (returning os.ErrNotExist when absent).
func LoadConfig(path string) (*model.AgentConfig, error) {
	if err := fsutil.RejectSymlink(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("agent config file too large")
	}
	var cfg model.AgentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SaveConfig writes AgentConfig atomically with mode 0600.
func SaveConfig(path string, cfg *model.AgentConfig) error {
	return fsutil.AtomicJSON(path, cfg, 0o600)
}

// LoadState reads AgentState from path, returning an empty state when the file does not exist.
func LoadState(path string) (*model.AgentState, error) {
	if err := fsutil.RejectSymlink(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &model.AgentState{}, nil
		}
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateBytes {
		return nil, errors.New("agent state file too large")
	}
	var st model.AgentState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SaveState writes AgentState atomically with mode 0600.
func SaveState(path string, st *model.AgentState) error {
	return fsutil.AtomicJSON(path, st, 0o600)
}

// ReadJSONMap reads a bounded JSON object from path.
func ReadJSONMap(path string) (map[string]any, error) {
	return fsutil.ReadJSONMap(path, maxStateBytes)
}

// Redactor holds a precomputed snapshot of sensitive values for pure in-memory log redaction.
type Redactor struct {
	secrets []string
}

// NewRedactor builds a Redactor once from the loaded config, optional local state, and extra secrets.
// Logging never re-reads state.db.
func NewRedactor(cfg *model.AgentConfig, state map[string]any, extra ...string) *Redactor {
	set := make(map[string]struct{})
	add := func(s string) {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	if cfg != nil {
		add(cfg.NodeToken)
	}
	for _, s := range extra {
		add(s)
	}
	if state != nil {
		keys := schema.SecretKeys()
		for _, k := range keys {
			if s, ok := state[k].(string); ok {
				add(s)
			}
		}
		if users, ok := state["users"].([]any); ok {
			for _, raw := range users {
				if u, ok := raw.(map[string]any); ok {
					for _, k := range keys {
						if s, ok := u[k].(string); ok {
							add(s)
						}
					}
				}
			}
		}
		if landings, ok := state["landings"].([]any); ok {
			for _, raw := range landings {
				if l, ok := raw.(map[string]any); ok {
					for _, k := range keys {
						if s, ok := l[k].(string); ok {
							add(s)
						}
					}
				}
			}
		}
	}
	list := make([]string, 0, len(set))
	for s := range set {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	return &Redactor{secrets: list}
}

// Redact replaces known secrets, UUIDs, and Bearer tokens, collapsing whitespace to at most 900 runes.
func (r *Redactor) Redact(message string) string {
	text := message
	if r != nil {
		for _, s := range r.secrets {
			text = strings.ReplaceAll(text, s, "[redacted]")
		}
	}
	text = uuidAnyRe.ReplaceAllString(text, "[uuid]")
	text = bearerRe.ReplaceAllString(text, "Bearer [redacted]")
	return fsutil.FoldText(text, 900)
}

// Log writes a UTC-timestamped redacted message to w (or os.Stderr if nil).
func (r *Redactor) Log(w io.Writer, message string) {
	if w == nil {
		w = os.Stderr
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	_, _ = fmt.Fprintf(w, "%s %s\n", ts, r.Redact(message))
}
