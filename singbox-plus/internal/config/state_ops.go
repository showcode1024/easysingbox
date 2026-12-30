package config

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/fsutil"
	landingpkg "github.com/showcode1024/easysingbox/singbox-plus/internal/landing"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
)

const (
	defaultUUID       = "a1126537-6b28-4fd3-856c-2514a7626a8b"
	defaultPrivateKey = "GOThQzAstrApbL92Kb-BU_7GXKOrRfNDQMK74qrEB0g"
	defaultPublicKey  = "pyrWuKuPUx-bt6NOFvugQEszO8XR2qYeKZhVw_dysCM"
	defaultShortID    = "884158a048b01725"
	defaultTUICPass   = "884158a048b01725"
	defaultSNI        = "www.python.org"
)

func defaultSNIForCountry(country string) string {
	switch strings.ToUpper(strings.TrimSpace(country)) {
	case "JP":
		return "www.yahoo.co.jp"
	case "SG":
		return "www.grab.com"
	case "KR":
		return "www.naver.com"
	case "HK":
		return "www.hku.hk"
	case "US":
		return "www.airbnb.com"
	case "TW":
		return "www.gskill.com"
	default:
		return defaultSNI
	}
}

// StateOps performs locked, validated CRUD operations against sb.json.
type StateOps struct {
	StatePath string
	NewMgr    func(statePath string) Manager
	LockFn    func(context.Context) (func(), error)
}

func (o StateOps) statePath() string {
	if o.StatePath != "" {
		return o.StatePath
	}
	return paths.StateFile()
}

// lock recovers interrupted transactions before reading state for a mutation.
func (o StateOps) lock(ctx context.Context) (func(), error) {
	acquire := o.LockFn
	if acquire == nil {
		acquire = Lock
	}
	unlock, err := acquire(ctx)
	if err != nil {
		return nil, err
	}
	if err := o.manager().Recover(ctx); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func (o StateOps) manager() Manager {
	if o.NewMgr != nil {
		return o.NewMgr(o.statePath())
	}
	return NewManager(o.statePath(), nil, nil)
}

func (o StateOps) read() (object, error) {
	return fsutil.ReadJSONMap(o.statePath(), int64(paths.DefaultMaxBody*4))
}

func (o StateOps) savePlain(st object) error {
	p := Layout(paths.Root(), o.statePath())
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := fsutil.AtomicWrite(p.State, data, 0o600, -1); err != nil {
		return err
	}
	info, yaml, err := Export(st, p, "")
	if err != nil {
		return err
	}
	if err := fsutil.AtomicWrite(p.Info, info, 0o600, -1); err != nil {
		return err
	}
	return fsutil.AtomicWrite(p.YAML, yaml, 0o600, -1)
}

func (o StateOps) commit(ctx context.Context, st object, restart bool) error {
	if !restart {
		return o.savePlain(st)
	}
	m := o.manager()
	return m.Apply(ctx, st, false)
}

// InitOptions configures state initialization.
type InitOptions struct {
	Defaults  bool
	ServerIP  string
	IPVersion string
	Country   string
	Flag      string
	Loc       string
	SNI       string
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomRealityKeypair() (priv, pub string, err error) {
	curve := ecdh.X25519()
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()),
		base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// Init creates an initial valid sb.json.
func (o StateOps) Init(ctx context.Context, opts InitOptions) (object, error) {
	if opts.ServerIP != "" {
		if err := schema.ValidateHost(opts.ServerIP); err != nil {
			return nil, fmt.Errorf("服务器 IP 格式无效: %w", err)
		}
	}
	ipVer := opts.IPVersion
	if ipVer == "" {
		ipVer = "ipv4"
	}
	if ipVer != "ipv4" && ipVer != "ipv6" {
		return nil, fmt.Errorf("ip-version 必须为 ipv4 或 ipv6")
	}
	sni := opts.SNI
	if sni == "" {
		sni = defaultSNIForCountry(opts.Country)
	}
	if !schema.IsValidSNI(sni) {
		return nil, fmt.Errorf("SNI 格式无效: %s", sni)
	}

	var uuidVal, privKey, pubKey, shortID, tuicPass, ssServer, ssUser, snellPSK, snellUser, failoverSecret string
	var err error
	if opts.Defaults {
		uuidVal = defaultUUID
		privKey = defaultPrivateKey
		pubKey = defaultPublicKey
		shortID = defaultShortID
		tuicPass = defaultTUICPass
		ssServer = paths.DefaultSS2022Pass
		ssUser = paths.DefaultUserSS2022Pass
		snellPSK = paths.DefaultSnellPSK
		snellUser = paths.DefaultUserSnellUserKey
	} else {
		if uuidVal, err = randomUUID(); err != nil {
			return nil, err
		}
		if privKey, pubKey, err = randomRealityKeypair(); err != nil {
			return nil, err
		}
		if shortID, err = randomHex(8); err != nil {
			return nil, err
		}
		if tuicPass, err = randomHex(16); err != nil {
			return nil, err
		}
		if ssServer, err = randomSS2022Key(); err != nil {
			return nil, err
		}
		if ssUser, err = randomSS2022Key(); err != nil {
			return nil, err
		}
		if snellPSK, err = randomSnellKey(); err != nil {
			return nil, err
		}
		if snellUser, err = randomSnellKey(); err != nil {
			return nil, err
		}
	}
	if failoverSecret, err = randomHex(24); err != nil {
		return nil, err
	}

	st := object{
		"server_ip":         opts.ServerIP,
		"ip_version":        ipVer,
		"country_code":      strings.ToUpper(opts.Country),
		"flag":              opts.Flag,
		"loc":               opts.Loc,
		"uuid":              uuidVal,
		"private_key":       privKey,
		"public_key":        pubKey,
		"short_id":          shortID,
		"tuic_pass":         tuicPass,
		"reality_sni":       sni,
		"tuic_sni":          sni,
		"ss2022_pass":       ssServer,
		"snell_psk":         snellPSK,
		"failover_secret":   failoverSecret,
		"blocked_domains":   []any{},
		"direct_domains":    []any{},
		"routing_rule_sets": []any{},
		"landings":          []any{},
		"nodes":             []any{},
		"users": []any{object{
			"name":          "myself",
			"uuid":          uuidVal,
			"tuic_pass":     tuicPass,
			"ss2022_pass":   ssUser,
			"snell_userkey": snellUser,
			"enabled":       true,
		}},
		"state_schema": 2,
	}

	unlock, err := o.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Lstat(o.statePath()); err == nil {
		return nil, errors.New("状态文件已存在，拒绝覆盖")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := o.savePlain(st); err != nil {
		return nil, err
	}
	return st, nil
}

// Validate checks sb.json structural integrity and cross-references.
func (o StateOps) Validate() error {
	st, err := o.read()
	if err != nil {
		return err
	}
	for _, key := range []string{"uuid", "private_key", "public_key", "short_id"} {
		if str(st, key) == "" {
			return fmt.Errorf("缺少字段: %s", key)
		}
	}
	if err := schema.ValidateUsers(st["users"], st["management"] != nil); err != nil {
		return err
	}
	landingIDs := map[string]bool{}
	for _, l := range records(st, "landings") {
		lid := str(l, "id")
		if lid == "" || landingIDs[lid] {
			return fmt.Errorf("落地 ID 为空或重复: %s", lid)
		}
		if _, err := landingpkg.NormalizeMap(l); err != nil {
			return fmt.Errorf("落地 %s 无效: %w", lid, err)
		}
		landingIDs[lid] = true
	}
	for _, n := range records(st, "nodes") {
		kind := schema.Protocol(str(n, "type"))
		if kind == "forward" {
			if _, err := schema.ParsePort(n["port"]); err != nil {
				return fmt.Errorf("节点端口无效: %s", str(n, "name"))
			}
			if _, err := forwardNetwork(n); err != nil {
				return fmt.Errorf("转发节点协议无效: %s", str(n, "name"))
			}
			if err := schema.ValidateHost(str(n, "target")); err != nil {
				return fmt.Errorf("转发目标地址无效: %s", str(n, "name"))
			}
			if _, err := schema.ParsePort(n["target_port"]); err != nil {
				return fmt.Errorf("转发目标端口无效: %s", str(n, "name"))
			}
			continue
		}
		if _, ok := schema.Protocols[kind]; !ok {
			return fmt.Errorf("未知节点协议: %s", str(n, "type"))
		}
		if _, err := schema.ParsePort(n["port"]); err != nil {
			return fmt.Errorf("节点端口无效: %s", str(n, "name"))
		}
		if str(n, "outbound_type") == "landing" {
			if !landingIDs[str(n, "landing_id")] {
				return fmt.Errorf("节点 %s 引用了不存在的主落地 %s", str(n, "name"), str(n, "landing_id"))
			}
			if bak := str(n, "backup_landing_id"); bak != "" && !landingIDs[bak] {
				return fmt.Errorf("节点 %s 引用了不存在的备落地 %s", str(n, "name"), bak)
			}
		}
	}
	p := Layout(paths.Root(), o.statePath())
	_, err = Render(st, p)
	return err
}

// SetIP updates public display IP metadata and exports info/yaml WITHOUT restarting sing-box.
func (o StateOps) SetIP(ctx context.Context, ip, ipVersion, country, flag, loc string) error {
	if err := schema.ValidateHost(ip); err != nil {
		return fmt.Errorf("IP 或域名格式无效: %w", err)
	}
	if ipVersion != "ipv4" && ipVersion != "ipv6" {
		return fmt.Errorf("ip-version 必须为 ipv4 或 ipv6")
	}
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	st["server_ip"] = ip
	st["ip_version"] = ipVersion
	if country != "" {
		st["country_code"] = strings.ToUpper(country)
	}
	if flag != "" {
		st["flag"] = flag
	}
	if loc != "" {
		st["loc"] = loc
	}
	return o.savePlain(st)
}
