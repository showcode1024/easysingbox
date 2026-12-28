package landing

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

const (
	// MaxInputBytes is the maximum accepted stdin length (16 KiB).
	MaxInputBytes = 16384
	// GenericErrorMessage is emitted when an error might otherwise expose raw input or secrets.
	GenericErrorMessage = "落地参数无效或含不支持的选项，请检查协议、认证凭据、加密方式、TLS 与分享链接参数。"
)

// SafeValidationError is a user-facing validation error whose message never embeds secrets or raw input.
type SafeValidationError struct {
	Message string
}

func (e *SafeValidationError) Error() string {
	return e.Message
}

func safeErr(msg string) error {
	return &SafeValidationError{Message: msg}
}

var (
	b64TextRegexp    = regexp.MustCompile(`^[A-Za-z0-9+/_-]+={0,2}$`)
	digitsRegexp     = regexp.MustCompile(`^[0-9]+$`)
	uuidDashedRegexp = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	uuidPlainRegexp  = regexp.MustCompile(`^[0-9A-Fa-f]{32}$`)
)

// Config is the canonical normalized landing outbound structure.
type Config struct {
	Type              string   `json:"type"`
	Server            string   `json:"server"`
	Port              int      `json:"port"`
	UUID              string   `json:"uuid,omitempty"`
	SNI               string   `json:"sni,omitempty"`
	PublicKey         string   `json:"public_key,omitempty"`
	ShortID           string   `json:"short_id,omitempty"`
	Fingerprint       string   `json:"fingerprint,omitempty"`
	Password          string   `json:"password,omitempty"`
	CongestionControl string   `json:"congestion_control,omitempty"`
	ALPN              []string `json:"alpn,omitempty"`
	Insecure          bool     `json:"insecure,omitempty"`
	UDPOverStream     bool     `json:"udp_over_stream,omitempty"`
	UDPRelayMode      string   `json:"udp_relay_mode,omitempty"`
	Username          string   `json:"username,omitempty"`
	Method            string   `json:"method,omitempty"`
}

// MarshalCanonicalJSON outputs exact canonical JSON matching the legacy parser contract
// (including empty string / false fields where required and omitting HTML escaping).
func (c Config) MarshalCanonicalJSON() ([]byte, error) {
	var payload any
	switch c.Type {
	case "vless":
		payload = struct {
			Type        string `json:"type"`
			Server      string `json:"server"`
			Port        int    `json:"port"`
			UUID        string `json:"uuid"`
			SNI         string `json:"sni"`
			PublicKey   string `json:"public_key"`
			ShortID     string `json:"short_id"`
			Fingerprint string `json:"fingerprint"`
		}{c.Type, c.Server, c.Port, c.UUID, c.SNI, c.PublicKey, c.ShortID, c.Fingerprint}
	case "tuic":
		if c.UDPOverStream {
			payload = struct {
				Type              string   `json:"type"`
				Server            string   `json:"server"`
				Port              int      `json:"port"`
				UUID              string   `json:"uuid"`
				SNI               string   `json:"sni"`
				Password          string   `json:"password"`
				CongestionControl string   `json:"congestion_control"`
				ALPN              []string `json:"alpn"`
				Insecure          bool     `json:"insecure"`
				UDPOverStream     bool     `json:"udp_over_stream"`
			}{c.Type, c.Server, c.Port, c.UUID, c.SNI, c.Password, c.CongestionControl, c.ALPN, c.Insecure, c.UDPOverStream}
		} else {
			payload = struct {
				Type              string   `json:"type"`
				Server            string   `json:"server"`
				Port              int      `json:"port"`
				UUID              string   `json:"uuid"`
				SNI               string   `json:"sni"`
				Password          string   `json:"password"`
				CongestionControl string   `json:"congestion_control"`
				ALPN              []string `json:"alpn"`
				Insecure          bool     `json:"insecure"`
				UDPOverStream     bool     `json:"udp_over_stream"`
				UDPRelayMode      string   `json:"udp_relay_mode"`
			}{c.Type, c.Server, c.Port, c.UUID, c.SNI, c.Password, c.CongestionControl, c.ALPN, c.Insecure, c.UDPOverStream, c.UDPRelayMode}
		}
	case "socks":
		if c.Username != "" {
			payload = struct {
				Type     string `json:"type"`
				Server   string `json:"server"`
				Port     int    `json:"port"`
				Username string `json:"username"`
				Password string `json:"password"`
			}{c.Type, c.Server, c.Port, c.Username, c.Password}
		} else {
			payload = struct {
				Type   string `json:"type"`
				Server string `json:"server"`
				Port   int    `json:"port"`
			}{c.Type, c.Server, c.Port}
		}
	case "shadowsocks":
		payload = struct {
			Type     string `json:"type"`
			Server   string `json:"server"`
			Port     int    `json:"port"`
			Method   string `json:"method"`
			Password string `json:"password"`
		}{c.Type, c.Server, c.Port, c.Method, c.Password}
	default:
		return nil, safeErr("仅支持 VLESS Reality、TUIC v5、SOCKS5 和 Shadowsocks")
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, safeErr(GenericErrorMessage)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Run reads up to MaxInputBytes+1 from r, parses either JSON or a share link,
// writes canonical JSON to w, and writes only safe error messages to errW.
func Run(r io.Reader, w, errW io.Writer, asJSON bool) int {
	raw, err := io.ReadAll(io.LimitReader(r, MaxInputBytes+1))
	if err != nil {
		_, _ = fmt.Fprintln(errW, GenericErrorMessage)
		return 1
	}
	if len(raw) > MaxInputBytes {
		_, _ = fmt.Fprintln(errW, "输入长度超过限制")
		return 1
	}
	if !utf8.Valid(raw) {
		_, _ = fmt.Fprintln(errW, GenericErrorMessage)
		return 1
	}

	var cfg Config
	if asJSON {
		cfg, err = NormalizeJSON(raw)
	} else {
		cfg, err = ParseLink(strings.TrimSpace(string(raw)))
	}
	if err != nil {
		var sve *SafeValidationError
		if errors.As(err, &sve) {
			_, _ = fmt.Fprintln(errW, sve.Message)
		} else {
			_, _ = fmt.Fprintln(errW, GenericErrorMessage)
		}
		return 1
	}

	out, err := cfg.MarshalCanonicalJSON()
	if err != nil {
		_, _ = fmt.Fprintln(errW, GenericErrorMessage)
		return 1
	}
	_, _ = fmt.Fprintln(w, string(out))
	return 0
}

// NormalizeJSON validates and normalizes a JSON-encoded landing configuration.
func NormalizeJSON(raw []byte) (Config, error) {
	if len(raw) > MaxInputBytes {
		return Config{}, safeErr("输入长度超过限制")
	}
	if !utf8.Valid(raw) {
		return Config{}, safeErr(GenericErrorMessage)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return Config{}, safeErr(GenericErrorMessage)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Config{}, safeErr(GenericErrorMessage)
	}
	m, ok := parsed.(map[string]any)
	if !ok {
		return Config{}, safeErr("落地配置必须为 JSON 对象")
	}
	return normalizeMap(m)
}

// NormalizeMap validates and normalizes a decoded landing JSON object.
func NormalizeMap(value map[string]any) (Config, error) {
	return normalizeMap(value)
}

func normalizeMap(value map[string]any) (Config, error) {
	if value == nil {
		return Config{}, safeErr("落地配置必须为 JSON 对象")
	}
	kind := "vless"
	if kindRaw, exists := value["type"]; exists {
		s, ok := kindRaw.(string)
		if !ok {
			return Config{}, safeErr("仅支持 VLESS Reality、TUIC v5、SOCKS5 和 Shadowsocks")
		}
		kind = s
	}
	allowed := map[string]map[string]bool{
		"vless":       {"id": true, "type": true, "server": true, "port": true, "display": true, "uuid": true, "sni": true, "public_key": true, "short_id": true, "fingerprint": true},
		"tuic":        {"id": true, "type": true, "server": true, "port": true, "display": true, "uuid": true, "password": true, "sni": true, "congestion_control": true, "alpn": true, "insecure": true, "udp_relay_mode": true, "udp_over_stream": true},
		"socks":       {"id": true, "type": true, "server": true, "port": true, "display": true, "username": true, "password": true},
		"shadowsocks": {"id": true, "type": true, "server": true, "port": true, "display": true, "method": true, "password": true},
	}[kind]
	if allowed == nil {
		return Config{}, safeErr("仅支持 VLESS Reality、TUIC v5、SOCKS5 和 Shadowsocks")
	}
	for k := range value {
		if !allowed[k] {
			return Config{}, safeErr("落地配置包含不支持的字段")
		}
	}

	if _, isBool := value["port"].(bool); isBool {
		return Config{}, safeErr("端口必须为 1-65535")
	}
	if _, isFloat := value["port"].(float64); isFloat {
		return Config{}, safeErr("端口必须为 1-65535")
	}
	port, err := schema.ParsePort(value["port"])
	if err != nil {
		return Config{}, safeErr("端口必须为 1-65535")
	}
	server, err := validateLandingHost(value["server"])
	if err != nil {
		return Config{}, err
	}

	switch kind {
	case "vless":
		return normalizeVLESS(value, server, port)
	case "tuic":
		return normalizeTUIC(value, server, port)
	case "socks":
		return normalizeSOCKS(value, server, port)
	case "shadowsocks":
		return normalizeShadowsocks(value, server, port)
	default:
		return Config{}, safeErr("仅支持 VLESS Reality、TUIC v5、SOCKS5 和 Shadowsocks")
	}
}

// ParseLink parses and validates a vless://, tuic://, socks://, socks5://, socks5h://, or ss:// share URI.
func ParseLink(raw string) (Config, error) {
	raw, err := validateText(raw, "分享链接", MaxInputBytes, false)
	if err != nil {
		return Config{}, err
	}
	beforeFrag, _, _ := strings.Cut(raw, "#")
	if hasInvalidPercentEncoding(beforeFrag) {
		return Config{}, safeErr("分享链接含无效百分号编码")
	}

	parts, err := splitURI(raw)
	if err != nil {
		return Config{}, err
	}
	switch parts.scheme {
	case "tuic", "vless", "socks", "socks5", "socks5h", "ss":
	default:
		return Config{}, safeErr("仅支持 vless://、tuic://、socks5://、socks:// 或 ss:// 分享链接")
	}
	if parts.path != "" && parts.path != "/" {
		return Config{}, safeErr("仅支持 vless://、tuic://、socks5://、socks:// 或 ss:// 分享链接")
	}

	values, err := parseQueryStrict(parts.query)
	if err != nil {
		return Config{}, err
	}
	q := &queryReader{values: values, used: make(map[string]bool)}

	switch parts.scheme {
	case "ss":
		return parseShadowsocksURI(parts, q)
	case "socks", "socks5", "socks5h":
		return parseSOCKSURI(parts, q)
	case "vless":
		return parseVLESSURI(parts, q)
	case "tuic":
		return parseTUICURI(parts, q)
	default:
		return Config{}, safeErr("仅支持 vless://、tuic://、socks5://、socks:// 或 ss:// 分享链接")
	}
}

type queryReader struct {
	values map[string]string
	used   map[string]bool
}

func strPtr(s string) *string { return &s }

func (q *queryReader) option(names []string, defaultVal *string) (*string, error) {
	var found []string
	for _, n := range names {
		if _, ok := q.values[n]; ok {
			found = append(found, n)
			q.used[n] = true
		}
	}
	if len(found) > 1 {
		return nil, safeErr("分享链接同义参数重复")
	}
	if len(found) == 1 {
		v := q.values[found[0]]
		return &v, nil
	}
	return defaultVal, nil
}

func (q *queryReader) requireOption(names, supported []string, defaultVal *string) error {
	sel, err := q.option(names, defaultVal)
	if err != nil {
		return err
	}
	if sel == nil {
		return safeErr("分享链接的 " + names[0] + " 不受支持")
	}
	lo := strings.ToLower(*sel)
	for _, s := range supported {
		if lo == s {
			return nil
		}
	}
	return safeErr("分享链接的 " + names[0] + " 不受支持")
}

func (q *queryReader) checkNoUnused(msg string) error {
	for k := range q.values {
		if !q.used[k] {
			return safeErr(msg)
		}
	}
	return nil
}

func splitUserinfoHostPort(netloc string) (hasUserinfo bool, rawUser, rawPass string, hasPass bool, server string, port int, err error) {
	hostport := netloc
	if at := strings.LastIndexByte(netloc, '@'); at >= 0 {
		hasUserinfo = true
		userinfo := netloc[:at]
		hostport = netloc[at+1:]
		if u, p, ok := strings.Cut(userinfo, ":"); ok {
			rawUser, rawPass, hasPass = u, p, true
		} else {
			rawUser = userinfo
		}
	}
	var hasPort bool
	server, port, hasPort, err = parseHostPort(hostport)
	if err != nil {
		return
	}
	if server == "" || !hasPort {
		err = safeErr("分享链接缺少地址或端口")
	}
	return
}

func validateText(v any, field string, limit int, allowEmpty bool) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", safeErr(field + " 格式无效")
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit || (!allowEmpty && s == "") {
		return "", safeErr(field + " 格式无效")
	}
	for _, r := range s {
		if r < 32 || r == 127 || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return "", safeErr(field + " 格式无效")
		}
	}
	return s, nil
}

func validateLandingHost(v any) (string, error) {
	s, err := validateText(v, "地址", 253, false)
	if err != nil {
		return "", err
	}
	if strings.Contains(s, "%") {
		return "", safeErr("地址格式无效")
	}
	if err := schema.ValidateHost(s); err != nil {
		return "", safeErr("地址格式无效")
	}
	return s, nil
}

func parseBoolean(v any, field string) (bool, error) {
	switch val := v.(type) {
	case bool:
		return val, nil
	case string:
		switch strings.ToLower(val) {
		case "1", "true":
			return true, nil
		case "0", "false":
			return false, nil
		}
	case json.Number:
		switch val.String() {
		case "1":
			return true, nil
		case "0":
			return false, nil
		}
	case int:
		if val == 1 {
			return true, nil
		}
		if val == 0 {
			return false, nil
		}
	case int64:
		if val == 1 {
			return true, nil
		}
		if val == 0 {
			return false, nil
		}
	}
	return false, safeErr(field + " 必须为 0/1 或 true/false")
}

func parseUUID(v any) (string, error) {
	s, err := validateText(v, "UUID", 36, false)
	if err != nil {
		return "", err
	}
	if uuidDashedRegexp.MatchString(s) {
		return strings.ToLower(s), nil
	}
	if uuidPlainRegexp.MatchString(s) {
		lo := strings.ToLower(s)
		return lo[0:8] + "-" + lo[8:12] + "-" + lo[12:16] + "-" + lo[16:20] + "-" + lo[20:32], nil
	}
	return "", safeErr("UUID 格式无效")
}

func b64DecodeText(value, field string) (string, error) {
	if value == "" || !b64TextRegexp.MatchString(value) || len(value)%4 == 1 {
		return "", safeErr(field + " Base64 格式无效")
	}
	padded := strings.NewReplacer("-", "+", "_", "/").Replace(value)
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	decoded, err := base64.StdEncoding.DecodeString(padded)
	if err != nil || !utf8.Valid(decoded) {
		return "", safeErr(field + " Base64 解码失败")
	}
	s := string(decoded)
	for _, r := range s {
		if r < 32 || r == 127 {
			return "", safeErr(field + " 包含非法控制字符")
		}
	}
	return s, nil
}

func hasInvalidPercentEncoding(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return true
			}
			i += 2
		}
	}
	return false
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func unquoteStrict(s string) (string, error) {
	decoded, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(decoded) {
		return "", safeErr(GenericErrorMessage)
	}
	return decoded, nil
}

func parseQueryStrict(query string) (map[string]string, error) {
	values := make(map[string]string)
	if query == "" {
		return values, nil
	}
	for _, part := range strings.Split(query, "&") {
		rawKey, rawVal, ok := strings.Cut(part, "=")
		if !ok {
			return nil, safeErr(GenericErrorMessage)
		}
		k, err := url.QueryUnescape(rawKey)
		if err != nil || !utf8.ValidString(k) {
			return nil, safeErr(GenericErrorMessage)
		}
		v, err := url.QueryUnescape(rawVal)
		if err != nil || !utf8.ValidString(v) {
			return nil, safeErr(GenericErrorMessage)
		}
		if _, dup := values[k]; dup {
			return nil, safeErr("分享链接含重复参数")
		}
		values[k] = v
	}
	return values, nil
}

type splitParts struct {
	scheme string
	netloc string
	path   string
	query  string
}

func splitURI(raw string) (splitParts, error) {
	beforeFrag, _, _ := strings.Cut(raw, "#")
	idx := strings.Index(beforeFrag, "://")
	if idx <= 0 {
		return splitParts{}, safeErr("仅支持 vless://、tuic://、socks5://、socks:// 或 ss:// 分享链接")
	}
	scheme := strings.ToLower(beforeFrag[:idx])
	rest := beforeFrag[idx+3:]
	rest, query, _ := strings.Cut(rest, "?")
	netloc := rest
	path := ""
	switch scheme {
	case "ss", "socks", "socks5", "socks5h", "tuic":
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			if slash := strings.IndexByte(rest[at+1:], '/'); slash >= 0 {
				netloc = rest[:at+1+slash]
				path = rest[at+1+slash:]
			}
		} else if scheme != "ss" {
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				netloc = rest[:slash]
				path = rest[slash:]
			}
		}
	default:
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			netloc = rest[:slash]
			path = rest[slash:]
		}
	}
	return splitParts{scheme: scheme, netloc: netloc, path: path, query: query}, nil
}

func parseHostPort(hostport string) (string, int, bool, error) {
	if hostport == "" {
		return "", 0, false, nil
	}
	var hostStr, portStr string
	if strings.HasPrefix(hostport, "[") {
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return "", 0, false, safeErr("分享链接地址或端口无效")
		}
		hostStr = hostport[1:end]
		rem := hostport[end+1:]
		if rem == "" {
			return hostStr, 0, false, nil
		}
		if !strings.HasPrefix(rem, ":") {
			return "", 0, false, safeErr("分享链接地址或端口无效")
		}
		portStr = rem[1:]
	} else {
		colon := strings.LastIndexByte(hostport, ':')
		if colon < 0 {
			return hostport, 0, false, nil
		}
		if strings.IndexByte(hostport, ':') != colon {
			return "", 0, false, safeErr("分享链接地址或端口无效")
		}
		hostStr = hostport[:colon]
		portStr = hostport[colon+1:]
	}
	if portStr == "" {
		return hostStr, 0, false, nil
	}
	if !digitsRegexp.MatchString(portStr) {
		return "", 0, false, safeErr("分享链接地址或端口无效")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return "", 0, false, safeErr("分享链接地址或端口无效")
	}
	return hostStr, p, true, nil
}
