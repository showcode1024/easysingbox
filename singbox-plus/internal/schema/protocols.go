package schema

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ProtocolSpec defines the shared metadata for a managed proxy protocol.
type ProtocolSpec struct {
	Name        string
	Network     string // "tcp" | "udp" | "tcp+udp"
	DefaultPort int
	CredField   string
}

// Protocols is the single source of truth for managed proxy protocols.
var Protocols = map[string]ProtocolSpec{
	"vless":  {Name: "vless", Network: "tcp", DefaultPort: 20001, CredField: "uuid"},
	"tuic":   {Name: "tuic", Network: "udp", DefaultPort: 20002, CredField: "tuic_pass"},
	"ss2022": {Name: "ss2022", Network: "tcp+udp", DefaultPort: 20003, CredField: "ss2022_pass"},
	"snell":  {Name: "snell", Network: "tcp", DefaultPort: 20004, CredField: "snell_userkey"},
}

var (
	// UserIDRe matches central user IDs (`u_` + 32 hex chars).
	UserIDRe = regexp.MustCompile(`^u_[0-9a-f]{32}$`)
	// NodeIDRe matches central node IDs (`n_` + 32 hex chars).
	NodeIDRe = regexp.MustCompile(`^n_[0-9a-f]{32}$`)
	// NameRe matches valid user names.
	NameRe = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)
	// CanonicalUUIDRe matches canonical hyphenated UUIDs (case-insensitive).
	CanonicalUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// TUICPassRe matches valid TUIC passwords.
	TUICPassRe = regexp.MustCompile(`^[A-Za-z0-9_-]{6,128}$`)
)

// Network returns the transport network string ("tcp", "udp", or "tcp+udp") for kind.
func Network(kind string) string {
	if spec, ok := Protocols[Protocol(kind)]; ok {
		return spec.Network
	}
	return ""
}

// NodeSNI and NodeServerKey keep legacy nodes on the installation defaults.
func NodeSNI(state, node map[string]any) string {
	if sni, _ := node["sni"].(string); sni != "" {
		return sni
	}
	key := "reality_sni"
	if kind, _ := node["type"].(string); Protocol(kind) == "tuic" {
		key = "tuic_sni"
	}
	sni, _ := state[key].(string)
	return sni
}

func NodeServerKey(state, node map[string]any) string {
	if key, _ := node["ss2022_pass"].(string); key != "" {
		return key
	}
	key, _ := state["ss2022_pass"].(string)
	return key
}

// NodeRealityPrivateKey, NodeRealityPublicKey, and NodeRealityShortID keep legacy nodes on the global Reality keys.
func NodeRealityPrivateKey(state, node map[string]any) string {
	if key, _ := node["private_key"].(string); key != "" {
		return key
	}
	key, _ := state["private_key"].(string)
	return key
}

func NodeRealityPublicKey(state, node map[string]any) string {
	if key, _ := node["public_key"].(string); key != "" {
		return key
	}
	key, _ := state["public_key"].(string)
	return key
}

func NodeRealityShortID(state, node map[string]any) string {
	if sid, _ := node["short_id"].(string); sid != "" {
		return sid
	}
	sid, _ := state["short_id"].(string)
	return sid
}

// NodeTUICPass returns a per-node TUIC password override if set, otherwise the user's password.
func NodeTUICPass(node map[string]any, userPass string) string {
	if pass, _ := node["tuic_pass"].(string); pass != "" {
		return pass
	}
	return userPass
}

// ValidateUserCred validates a user credential value for the given protocol name.
func ValidateUserCred(proto, val string) bool {
	switch proto {
	case "vless", "uuid":
		return CanonicalUUIDRe.MatchString(val)
	case "tuic", "tuic_pass":
		return TUICPassRe.MatchString(val)
	case "ss2022", "ss2022_pass":
		return IsValidSS2022Pass(val)
	case "snell", "snell_userkey":
		return IsValidSnellUserKey(val)
	default:
		return false
	}
}

// SecretKeys returns all user credential and server root secret field names for log redaction.
func SecretKeys() []string {
	keys := []string{"uuid", "private_key", "short_id", "tuic_pass", "snell_psk", "ss2022_pass", "failover_secret", "snell_userkey", "password", "node_token", "join_code"}
	sort.Strings(keys)
	return keys
}

// ValidateUsers validates a slice of user objects from sb.json and checks uniqueness.
func ValidateUsers(raw any, requireID bool) error {
	slice, ok := raw.([]any)
	if !ok {
		if maps, ok2 := raw.([]map[string]any); ok2 {
			slice = make([]any, len(maps))
			for i, m := range maps {
				slice[i] = m
			}
		} else {
			return fmt.Errorf("invalid user list")
		}
	}
	if len(slice) > 20000 {
		return fmt.Errorf("user list too large")
	}
	names := make(map[string]struct{}, len(slice))
	ids := make(map[string]struct{}, len(slice))
	seen := map[string]map[string]struct{}{
		"uuid":          make(map[string]struct{}, len(slice)),
		"ss2022_pass":   make(map[string]struct{}, len(slice)),
		"snell_userkey": make(map[string]struct{}, len(slice)),
	}
	for _, entry := range slice {
		u, ok := entry.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid user record")
		}
		name, _ := u["name"].(string)
		if !NameRe.MatchString(name) {
			return fmt.Errorf("invalid user name")
		}
		if _, dup := names[name]; dup {
			return fmt.Errorf("duplicate user name: %s", name)
		}
		names[name] = struct{}{}
		for proto, spec := range Protocols {
			val, _ := u[spec.CredField].(string)
			if !ValidateUserCred(proto, val) {
				return fmt.Errorf("invalid %s for user %s", spec.CredField, name)
			}
			if uniq, track := seen[spec.CredField]; track {
				norm := val
				if spec.CredField == "uuid" {
					norm = strings.ToLower(val)
				}
				if _, dup := uniq[norm]; dup {
					return fmt.Errorf("duplicate %s in users", spec.CredField)
				}
				uniq[norm] = struct{}{}
			}
		}
		if requireID {
			uid, _ := u["id"].(string)
			if !UserIDRe.MatchString(uid) {
				return fmt.Errorf("invalid user id for %s", name)
			}
			if _, dup := ids[uid]; dup {
				return fmt.Errorf("duplicate user id: %s", uid)
			}
			ids[uid] = struct{}{}
		}
	}
	return nil
}
