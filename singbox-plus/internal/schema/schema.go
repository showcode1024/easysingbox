// Package schema centralizes protocol, port, host, user-flag, and identifier
// rules shared across inventory, config, landing, and agent packages.
package schema

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	domainLabelRe    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	digitsOnlyRe     = regexp.MustCompile(`^[0-9]+$`)
	ss2022PassRe     = regexp.MustCompile(`^[A-Za-z0-9+/]{21}[AQgw]==$`)
	snellUserKeyRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{6,128}$`)
	realityShortIDRe = regexp.MustCompile(`^[0-9a-fA-F]{2,16}$`)
)

// DeriveRealityPublicKey validates an X25519 Reality private key (43-char raw URL-safe Base64)
// and returns the matching public key in the same encoding.
func DeriveRealityPublicKey(privKey string) (string, error) {
	if len(privKey) != 43 {
		return "", fmt.Errorf("Reality Private Key 格式无效")
	}
	raw, err := base64.RawURLEncoding.DecodeString(privKey)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("Reality Private Key 格式无效")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("Reality Private Key 格式无效")
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// IsValidRealityShortID validates a Reality short ID (even-length hex, 2..16 chars).
func IsValidRealityShortID(s string) bool {
	return len(s)%2 == 0 && realityShortIDRe.MatchString(s)
}

// IsValidSS2022Pass validates a 16-byte standard Base64 key for 2022-blake3-aes-128-gcm.
func IsValidSS2022Pass(s string) bool {
	return ss2022PassRe.MatchString(s)
}

// IsValidSnellUserKey validates a Snell v6 per-user userkey.
func IsValidSnellUserKey(s string) bool {
	return snellUserKeyRe.MatchString(s)
}

// IsValidSnellPSK validates a Snell v6 server PSK (12..255 bytes, no whitespace/control chars).
func IsValidSnellPSK(s string) bool {
	if len(s) < 12 || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// Protocol returns the base protocol prefix of a node type (e.g. "vless-direct" -> "vless").
func Protocol(kind string) string {
	proto, _, _ := strings.Cut(kind, "-")
	return proto
}

// IsManagedProtocol reports whether a node type is managed by the center panel.
func IsManagedProtocol(kind string) bool {
	proto := Protocol(kind)
	return proto == "vless" || proto == "tuic" || proto == "ss2022" || proto == "snell"
}

// IsUserEnabled returns whether a user record is enabled. Missing "enabled"
// defaults to true; non-boolean values are treated as disabled only when false
// is clearly invalid (strict callers should validate user records first).
func IsUserEnabled(u map[string]any) bool {
	v, exists := u["enabled"]
	if !exists || v == nil {
		return true
	}
	b, ok := v.(bool)
	if !ok {
		return false
	}
	return b
}

// ParsePort parses a strict TCP/UDP port (1..65535) from JSON numbers, Go ints,
// integral float64s, or unpadded decimal strings.
func ParsePort(v any) (int, error) {
	switch x := v.(type) {
	case int:
		return validatePortRange(x)
	case int64:
		if x < 1 || x > 65535 {
			return 0, fmt.Errorf("port out of range (1..65535)")
		}
		return int(x), nil
	case uint64:
		if x < 1 || x > 65535 {
			return 0, fmt.Errorf("port out of range (1..65535)")
		}
		return int(x), nil
	case json.Number:
		s := strings.TrimSpace(x.String())
		if !digitsOnlyRe.MatchString(s) {
			return 0, fmt.Errorf("invalid port")
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, fmt.Errorf("invalid port")
		}
		return validatePortRange(n)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < 1 || x > 65535 {
			return 0, fmt.Errorf("port out of range (1..65535)")
		}
		return int(x), nil
	case string:
		s := strings.TrimSpace(x)
		if !digitsOnlyRe.MatchString(s) || (len(s) > 1 && strings.HasPrefix(s, "0")) {
			return 0, fmt.Errorf("invalid port")
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, fmt.Errorf("invalid port")
		}
		return validatePortRange(n)
	default:
		return 0, fmt.Errorf("invalid port")
	}
}

func validatePortRange(n int) (int, error) {
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port out of range (1..65535)")
	}
	return n, nil
}

// ValidateHost validates a DNS hostname or literal IPv4/IPv6 address, rejecting
// whitespace, URL delimiters, malformed dotted-numeric strings, underscores,
// and overlong labels.
func ValidateHost(host string) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("invalid host length")
	}
	if strings.ContainsAny(host, " \t\r\n/?#@\\") {
		return fmt.Errorf("invalid characters in host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	// Reject strings that contain ':' (must have been valid IPv6 above).
	if strings.Contains(host, ":") {
		return fmt.Errorf("invalid IPv6 host")
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if !domainLabelRe.MatchString(label) {
			return fmt.Errorf("invalid hostname label")
		}
		if !digitsOnlyRe.MatchString(label) {
			allNumeric = false
		}
	}
	// Reject malformed dotted-numeric strings like "999.999.999.999" or "1.2.3.4.5".
	if allNumeric {
		return fmt.Errorf("invalid IPv4 address")
	}
	return nil
}

// ValidateHostAndPort validates an unbracketed host or IP plus port (1..65535).
func ValidateHostAndPort(host string, port int) error {
	if err := ValidateHost(host); err != nil {
		return err
	}
	_, err := validatePortRange(port)
	return err
}

// IsValidSNI validates a TLS SNI server name (hostname or IP literal).
func IsValidSNI(sni string) bool {
	return ValidateHost(sni) == nil
}
