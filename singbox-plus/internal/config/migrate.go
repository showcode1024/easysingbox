package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
)

var unsafeLabel = regexp.MustCompile("[^a-zA-Z0-9]")

func landingID(server string, port any) string {
	return fmt.Sprintf("landing_%s_%v", unsafeLabel.ReplaceAllString(server, "_"), port)
}

func randomSS2022Key() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func randomSnellKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Normalize only fills missing installation fields. The root credentials remain
// available to legacy VLESS landings, independent of the current user list.
func Normalize(s object, defaults bool) error {
	for _, key := range []string{"blocked_domains", "direct_domains", "routing_rule_sets", "landings", "nodes"} {
		if _, ok := s[key]; !ok {
			s[key] = []any{}
		}
		if _, ok := s[key].([]any); !ok {
			return fmt.Errorf("%s 必须为数组", key)
		}
	}
	if _, ok := s["users"]; !ok {
		ssUserKey := paths.DefaultUserSS2022Pass
		snellUserKey := paths.DefaultUserSnellUserKey
		if !defaults {
			var err error
			if ssUserKey, err = randomSS2022Key(); err != nil {
				return err
			}
			if snellUserKey, err = randomSnellKey(); err != nil {
				return err
			}
		}
		s["users"] = []any{object{
			"name":          "myself",
			"uuid":          s["uuid"],
			"tuic_pass":     get(s, "tuic_pass", s["short_id"]),
			"ss2022_pass":   ssUserKey,
			"snell_userkey": snellUserKey,
		}}
	}
	if _, ok := s["users"].([]any); !ok {
		return fmt.Errorf("users 必须为数组")
	}
	if s["ip_version"] == nil {
		s["ip_version"] = "ipv4"
	}
	for _, k := range []string{"ss2022_pass", "snell_psk", "failover_secret"} {
		if str(s, k) != "" {
			continue
		}
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		switch k {
		case "ss2022_pass":
			s[k] = base64.StdEncoding.EncodeToString(b[:16])
			if defaults {
				s[k] = paths.DefaultSS2022Pass
			}
		case "snell_psk":
			s[k] = hex.EncodeToString(b[:16])
			if defaults {
				s[k] = paths.DefaultSnellPSK
			}
		default:
			s[k] = hex.EncodeToString(b)
		}
	}
	seenSS := map[string]bool{str(s, "ss2022_pass"): true}
	seenSnell := map[string]bool{str(s, "snell_psk"): true}
	for _, u := range records(s, "users") {
		if u != nil {
			seenSS[str(u, "ss2022_pass")] = true
			seenSnell[str(u, "snell_userkey")] = true
		}
	}
	for i, u := range records(s, "users") {
		if u == nil {
			return fmt.Errorf("无效用户记录")
		}
		if str(u, "ss2022_pass") == "" {
			if defaults && i == 0 && !seenSS[paths.DefaultUserSS2022Pass] {
				u["ss2022_pass"] = paths.DefaultUserSS2022Pass
			} else {
				for {
					k, err := randomSS2022Key()
					if err != nil {
						return err
					}
					if !seenSS[k] {
						u["ss2022_pass"] = k
						break
					}
				}
			}
			seenSS[str(u, "ss2022_pass")] = true
		}
		if str(u, "snell_userkey") == "" {
			if defaults && i == 0 && !seenSnell[paths.DefaultUserSnellUserKey] {
				u["snell_userkey"] = paths.DefaultUserSnellUserKey
			} else {
				for {
					k, err := randomSnellKey()
					if err != nil {
						return err
					}
					if !seenSnell[k] {
						u["snell_userkey"] = k
						break
					}
				}
			}
			seenSnell[str(u, "snell_userkey")] = true
		}
	}
	ids, addresses := map[string]bool{}, map[string]string{}
	for _, l := range records(s, "landings") {
		if l == nil {
			return fmt.Errorf("无效落地记录")
		}
		if l["type"] == nil {
			l["type"] = "vless"
		}
		id := landingID(str(l, "server"), l["port"])
		if str(l, "id") == "" {
			l["id"] = id
		}
		ids[str(l, "id")] = true
		addresses[fmt.Sprint(l["server"], ":", l["port"])] = str(l, "id")
	}
	for _, n := range records(s, "nodes") {
		if n == nil {
			return fmt.Errorf("无效入口记录")
		}
		if n["protocol"] == nil {
			n["protocol"] = map[string]string{"tuic": "udp", "vless": "tcp", "ss2022": "tcp+udp", "snell": "tcp", "forward": "tcp+udp"}[protocol(n)]
		}
		if n["outbound_type"] == nil {
			n["outbound_type"] = "direct"
			if strings.HasSuffix(str(n, "type"), "-relay") {
				n["outbound_type"] = "landing"
			}
		}
		if protocol(n) == "snell" && str(n, "psk") == "" {
			n["psk"] = s["snell_psk"]
		}
		if n["outbound_type"] != "landing" || n["landing_server"] == nil {
			continue
		}
		server, port := str(n, "landing_server"), n["landing_port"]
		key := fmt.Sprint(server, ":", port)
		if !ids[str(n, "landing_id")] {
			id := addresses[key]
			if id == "" {
				id = landingID(server, port)
				if ids[id] {
					return fmt.Errorf("旧落地 ID 冲突，请保留原状态核对")
				}
				l := object{"id": id, "type": "vless", "server": server, "port": port, "display": get(n, "landing_display", server),
					"uuid": get(n, "landing_uuid", s["uuid"]), "public_key": get(n, "landing_public_key", s["public_key"]),
					"short_id": get(n, "landing_short_id", s["short_id"]), "sni": get(n, "landing_sni", s["reality_sni"])}
				s["landings"] = append(s["landings"].([]any), l)
				ids[id] = true
				addresses[key] = id
			}
			n["landing_id"] = id
		}
		for _, k := range []string{"server", "port", "display", "uuid", "public_key", "short_id", "sni"} {
			delete(n, "landing_"+k)
		}
	}
	s["state_schema"] = 2
	return nil
}
