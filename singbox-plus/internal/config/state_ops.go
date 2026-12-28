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
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	landingpkg "github.com/showcode1024/singbox-auto/singbox-plus/internal/landing"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

const (
	defaultUUID       = "a1126537-6b28-4fd3-856c-2514a7626a8b"
	defaultPrivateKey = "GOThQzAstrApbL92Kb-BU_7GXKOrRfNDQMK74qrEB0g"
	defaultPublicKey  = "pyrWuKuPUx-bt6NOFvugQEszO8XR2qYeKZhVw_dysCM"
	defaultShortID    = "884158a048b01725"
	defaultTUICPass   = "884158a048b01725"
	defaultSNI        = "www.python.org"
)

var (
	domainItemRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	ruleTagRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	intervalRe   = regexp.MustCompile(`^[1-9][0-9]*[smhd]$`)
)

// StateOps performs locked, validated CRUD operations against sb.json.
type StateOps struct {
	StatePath string
	NewMgr    func(statePath string) Manager
	LockFn    func(context.Context) (func(), error)
	WriteOnly bool // test helper when only persistence/export is needed
}

func (o StateOps) statePath() string {
	if o.StatePath != "" {
		return o.StatePath
	}
	return paths.StateFile()
}

func (o StateOps) lock(ctx context.Context) (func(), error) {
	if o.LockFn != nil {
		return o.LockFn(ctx)
	}
	return Lock(ctx)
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
	if o.WriteOnly {
		return o.savePlain(st)
	}
	m := o.manager()
	if !restart {
		return o.savePlain(st)
	}
	if err := m.Recover(ctx); err != nil {
		return err
	}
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
		sni = defaultSNI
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

func protoOverlap(a, b string) bool {
	return a == "tcp+udp" || b == "tcp+udp" || a == b
}

func checkPortInState(st object, p int, proto, ignoreTag string) error {
	if p < paths.MinNodePort || p > 65535 {
		return fmt.Errorf("端口必须为 %d..65535", paths.MinNodePort)
	}
	if p == paths.V2RayAPIPort || p == paths.FailoverAPIPort {
		return fmt.Errorf("端口 %d 为内部保留端口", p)
	}
	if proto != "tcp" && proto != "udp" && proto != "tcp+udp" {
		return fmt.Errorf("协议必须为 tcp、udp 或 tcp+udp")
	}
	for _, n := range records(st, "nodes") {
		if ignoreTag != "" && str(n, "tag") == ignoreTag {
			continue
		}
		if port(n) == p && protoOverlap(proto, schema.Network(str(n, "type"))) {
			return fmt.Errorf("端口 %d (%s) 与节点 %s 冲突", p, proto, str(n, "name"))
		}
	}
	return nil
}

// CheckPort checks whether port is available for proto inside sb.json.
func (o StateOps) CheckPort(p int, proto, ignoreTag string) error {
	st, err := o.read()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return checkPortInState(object{}, p, proto, ignoreTag)
		}
		return err
	}
	return checkPortInState(st, p, proto, ignoreTag)
}

// NextPort finds the first unused port >= start for proto inside sb.json.
func (o StateOps) NextPort(start int, proto string) (int, error) {
	if start < paths.MinNodePort {
		start = paths.MinNodePort
	}
	st, err := o.read()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if st == nil {
		st = object{}
	}
	for p := start; p <= 65535; p++ {
		if checkPortInState(st, p, proto, "") == nil {
			return p, nil
		}
	}
	for p := paths.MinNodePort; p < start; p++ {
		if checkPortInState(st, p, proto, "") == nil {
			return p, nil
		}
	}
	return 0, fmt.Errorf("没有可用端口")
}

// NodeAddOptions defines parameters for adding a node.
type NodeAddOptions struct {
	Type    string
	Port    int
	Landing string
	Backup  string
	PSK     string
	BlockCN bool
}

func makeNodeName(st object, kind, outbound string) string {
	flag := str(st, "flag")
	loc := str(st, "loc")
	base := kind
	if flag != "" || loc != "" {
		base = flag + loc + "-" + kind
	}
	if outbound == "landing" {
		base += "-relay"
	}
	used := map[string]bool{}
	for _, n := range records(st, "nodes") {
		used[str(n, "name")] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
	return base
}

func findLanding(st object, id string) object {
	for _, l := range records(st, "landings") {
		if str(l, "id") == id {
			return l
		}
	}
	return nil
}

// NodeAdd appends a new inbound node and applies config.
func (o StateOps) NodeAdd(ctx context.Context, opts NodeAddOptions) (object, error) {
	spec, ok := schema.Protocols[opts.Type]
	if !ok {
		return nil, fmt.Errorf("不支持的协议类型: %s", opts.Type)
	}
	unlock, err := o.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return nil, err
	}
	if err := checkPortInState(st, opts.Port, spec.Network, ""); err != nil {
		return nil, err
	}
	outbound := "direct"
	nodeType := opts.Type + "-direct"
	if opts.Landing != "" {
		if findLanding(st, opts.Landing) == nil {
			return nil, fmt.Errorf("落地不存在: %s", opts.Landing)
		}
		if opts.Backup != "" {
			if opts.Backup == opts.Landing {
				return nil, fmt.Errorf("主备落地不能相同")
			}
			if findLanding(st, opts.Backup) == nil {
				return nil, fmt.Errorf("备用落地不存在: %s", opts.Backup)
			}
		}
		outbound = "landing"
		nodeType = opts.Type + "-relay"
	}
	tag := fmt.Sprintf("%s-%d", nodeType, opts.Port)
	for _, n := range records(st, "nodes") {
		if str(n, "tag") == tag {
			suffix, _ := randomHex(3)
			tag = fmt.Sprintf("%s-%d-%s", nodeType, opts.Port, suffix)
			break
		}
	}
	node := object{
		"type":          nodeType,
		"protocol":      spec.Network,
		"name":          makeNodeName(st, opts.Type, outbound),
		"tag":           tag,
		"port":          opts.Port,
		"outbound_type": outbound,
	}
	if outbound == "landing" {
		node["landing_id"] = opts.Landing
		if opts.Backup != "" {
			node["backup_landing_id"] = opts.Backup
		}
	}
	if opts.Type == "ss2022" && opts.BlockCN {
		node["block_cn"] = true
	}
	if opts.Type == "snell" {
		psk := opts.PSK
		if psk == "" {
			psk, err = randomSnellKey()
			if err != nil {
				return nil, err
			}
		}
		if !schema.IsValidSnellPSK(psk) {
			return nil, fmt.Errorf("Snell PSK 格式无效")
		}
		node["psk"] = psk
	}
	nodes, _ := st["nodes"].([]any)
	st["nodes"] = append(nodes, node)
	if err := o.commit(ctx, st, true); err != nil {
		return nil, err
	}
	return node, nil
}

// NodeEditOptions defines optional mutations on an existing 1-based node index.
type NodeEditOptions struct {
	Index     int
	Port      int
	SNI       string
	PSK       string
	SS2022Key string
	Outbound  string
	Landing   string
	Backup    string // "none" clears backup landing
	BlockCN   *bool
}

// NodeEdit modifies an existing node by 1-based index and applies config.
func (o StateOps) NodeEdit(ctx context.Context, opts NodeEditOptions) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	nodes := records(st, "nodes")
	if opts.Index < 1 || opts.Index > len(nodes) {
		return fmt.Errorf("节点序号无效: %d", opts.Index)
	}
	node := nodes[opts.Index-1]
	kind := schema.Protocol(str(node, "type"))
	spec := schema.Protocols[kind]
	if opts.Port > 0 {
		if err := checkPortInState(st, opts.Port, spec.Network, str(node, "tag")); err != nil {
			return err
		}
		node["port"] = opts.Port
	}
	if opts.SNI != "" {
		if !schema.IsValidSNI(opts.SNI) {
			return fmt.Errorf("SNI 格式无效: %s", opts.SNI)
		}
		if kind == "tuic" {
			st["tuic_sni"] = opts.SNI
		} else if kind == "vless" {
			st["reality_sni"] = opts.SNI
		}
	}
	if opts.PSK != "" {
		if kind != "snell" || !schema.IsValidSnellPSK(opts.PSK) {
			return fmt.Errorf("Snell PSK 无效或节点不是 Snell")
		}
		node["psk"] = opts.PSK
	}
	if opts.SS2022Key != "" {
		if !schema.IsValidSS2022Pass(opts.SS2022Key) {
			return fmt.Errorf("SS-2022 服务端密钥无效")
		}
		st["ss2022_pass"] = opts.SS2022Key
	}
	if opts.BlockCN != nil {
		if kind != "ss2022" {
			return fmt.Errorf("仅 SS-2022 节点支持禁 CN 选项")
		}
		if *opts.BlockCN {
			node["block_cn"] = true
		} else {
			delete(node, "block_cn")
		}
	}
	if opts.Outbound == "direct" {
		node["outbound_type"] = "direct"
		node["type"] = kind + "-direct"
		delete(node, "landing_id")
		delete(node, "backup_landing_id")
	} else if opts.Outbound == "landing" || opts.Landing != "" {
		lid := opts.Landing
		if lid == "" {
			lid = str(node, "landing_id")
		}
		if findLanding(st, lid) == nil {
			return fmt.Errorf("落地不存在: %s", lid)
		}
		node["outbound_type"] = "landing"
		node["type"] = kind + "-relay"
		node["landing_id"] = lid
	}
	if opts.Backup == "none" {
		delete(node, "backup_landing_id")
	} else if opts.Backup != "" {
		if str(node, "outbound_type") != "landing" || opts.Backup == str(node, "landing_id") {
			return fmt.Errorf("备用落地不能与主落地相同或用于直出节点")
		}
		if findLanding(st, opts.Backup) == nil {
			return fmt.Errorf("备用落地不存在: %s", opts.Backup)
		}
		node["backup_landing_id"] = opts.Backup
	}
	return o.commit(ctx, st, true)
}

// NodeDel deletes nodes by 1-based indices and applies config.
func (o StateOps) NodeDel(ctx context.Context, indices []int) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	nodes := records(st, "nodes")
	drop := map[int]bool{}
	for _, idx := range indices {
		if idx < 1 || idx > len(nodes) {
			return fmt.Errorf("节点序号无效: %d", idx)
		}
		drop[idx-1] = true
	}
	kept := make([]any, 0, len(nodes)-len(drop))
	for i, n := range nodes {
		if !drop[i] {
			kept = append(kept, n)
		}
	}
	st["nodes"] = kept
	return o.commit(ctx, st, true)
}

func landingToMap(c landingpkg.Config, id, display string) object {
	raw, _ := c.MarshalCanonicalJSON()
	var m object
	_ = json.Unmarshal(raw, &m)
	m["id"] = id
	if display == "" {
		display = c.Server
	}
	m["display"] = display
	return m
}

// LandingAdd validates a JSON landing payload and adds it to sb.json (no restart needed until referenced).
func (o StateOps) LandingAdd(ctx context.Context, rawJSON []byte, display string) (object, error) {
	cfg, err := landingpkg.NormalizeJSON(rawJSON)
	if err != nil {
		return nil, err
	}
	unlock, err := o.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return nil, err
	}
	baseID := landingID(cfg.Server, cfg.Port)
	id := baseID
	for suffix := 2; findLanding(st, id) != nil; suffix++ {
		id = fmt.Sprintf("%s_%d", baseID, suffix)
	}
	entry := landingToMap(cfg, id, display)
	landings, _ := st["landings"].([]any)
	st["landings"] = append(landings, entry)
	if err := o.commit(ctx, st, false); err != nil {
		return nil, err
	}
	return entry, nil
}

// LandingEdit replaces a landing at 1-based index; restarts only if referenced by a node.
func (o StateOps) LandingEdit(ctx context.Context, index int, rawJSON []byte, display string) error {
	cfg, err := landingpkg.NormalizeJSON(rawJSON)
	if err != nil {
		return err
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
	landings := records(st, "landings")
	if index < 1 || index > len(landings) {
		return fmt.Errorf("落地序号无效: %d", index)
	}
	oldID := str(landings[index-1], "id")
	if display == "" {
		display = str(landings[index-1], "display")
	}
	landings[index-1] = landingToMap(cfg, oldID, display)
	raw := make([]any, len(landings))
	for i, l := range landings {
		raw[i] = l
	}
	st["landings"] = raw
	referenced := len(referencingNodes(st, oldID)) > 0
	return o.commit(ctx, st, referenced)
}

func referencingNodes(st object, lid string) []string {
	var refs []string
	for _, n := range records(st, "nodes") {
		if str(n, "landing_id") == lid || str(n, "backup_landing_id") == lid {
			refs = append(refs, str(n, "name"))
		}
	}
	return refs
}

// LandingDel removes an unreferenced landing by 1-based index.
func (o StateOps) LandingDel(ctx context.Context, index int) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	landings := records(st, "landings")
	if index < 1 || index > len(landings) {
		return fmt.Errorf("落地序号无效: %d", index)
	}
	lid := str(landings[index-1], "id")
	if refs := referencingNodes(st, lid); len(refs) > 0 {
		return fmt.Errorf("落地仍被节点引用，无法删除: %s", strings.Join(refs, ", "))
	}
	kept := make([]any, 0, len(landings)-1)
	for i, l := range landings {
		if i != index-1 {
			kept = append(kept, l)
		}
	}
	st["landings"] = kept
	return o.commit(ctx, st, false)
}

// UserInput holds fields for creating or updating a local user.
type UserInput struct {
	Name         string `json:"name"`
	UUID         string `json:"uuid"`
	TUICPass     string `json:"tuic_pass"`
	SS2022Pass   string `json:"ss2022_pass"`
	SnellUserKey string `json:"snell_userkey"`
	Reset        bool   `json:"reset"`
}

func requireStandaloneUsers(st object) error {
	if st["management"] != nil {
		return errors.New("托管用户仅可通过中控修改")
	}
	return nil
}

// UserAdd adds a standalone user and applies config.
func (o StateOps) UserAdd(ctx context.Context, in UserInput) (object, error) {
	unlock, err := o.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return nil, err
	}
	if err := requireStandaloneUsers(st); err != nil {
		return nil, err
	}
	if in.UUID == "" {
		in.UUID, err = randomUUID()
		if err != nil {
			return nil, err
		}
	}
	if in.TUICPass == "" {
		in.TUICPass, err = randomHex(16)
		if err != nil {
			return nil, err
		}
	}
	if in.SS2022Pass == "" {
		in.SS2022Pass, err = randomSS2022Key()
		if err != nil {
			return nil, err
		}
	}
	if in.SnellUserKey == "" {
		in.SnellUserKey, err = randomSnellKey()
		if err != nil {
			return nil, err
		}
	}
	user := object{
		"name":          in.Name,
		"uuid":          strings.ToLower(in.UUID),
		"tuic_pass":     in.TUICPass,
		"ss2022_pass":   in.SS2022Pass,
		"snell_userkey": in.SnellUserKey,
		"enabled":       true,
	}
	users, _ := st["users"].([]any)
	nextUsers := append(append([]any{}, users...), user)
	if err := schema.ValidateUsers(nextUsers, false); err != nil {
		return nil, err
	}
	st["users"] = nextUsers
	if err := o.commit(ctx, st, true); err != nil {
		return nil, err
	}
	return user, nil
}

// UserEdit modifies a standalone user by 1-based index and applies config.
func (o StateOps) UserEdit(ctx context.Context, index int, in UserInput) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	if err := requireStandaloneUsers(st); err != nil {
		return err
	}
	users := records(st, "users")
	if index < 1 || index > len(users) {
		return fmt.Errorf("用户序号无效: %d", index)
	}
	u := users[index-1]
	if in.Name != "" {
		u["name"] = in.Name
	}
	if in.Reset {
		u["uuid"], _ = randomUUID()
		u["tuic_pass"], _ = randomHex(16)
		u["ss2022_pass"], _ = randomSS2022Key()
		u["snell_userkey"], _ = randomSnellKey()
	} else {
		if in.UUID != "" {
			u["uuid"] = strings.ToLower(in.UUID)
		}
		if in.TUICPass != "" {
			u["tuic_pass"] = in.TUICPass
		}
		if in.SS2022Pass != "" {
			u["ss2022_pass"] = in.SS2022Pass
		}
		if in.SnellUserKey != "" {
			u["snell_userkey"] = in.SnellUserKey
		}
	}
	raw := make([]any, len(users))
	for i, item := range users {
		raw[i] = item
	}
	if err := schema.ValidateUsers(raw, false); err != nil {
		return err
	}
	st["users"] = raw
	return o.commit(ctx, st, true)
}

// UserDel removes a standalone user by 1-based index and applies config.
func (o StateOps) UserDel(ctx context.Context, index int) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	if err := requireStandaloneUsers(st); err != nil {
		return err
	}
	users := records(st, "users")
	if index < 1 || index > len(users) {
		return fmt.Errorf("用户序号无效: %d", index)
	}
	kept := make([]any, 0, len(users)-1)
	for i, u := range users {
		if i != index-1 {
			kept = append(kept, u)
		}
	}
	st["users"] = kept
	return o.commit(ctx, st, true)
}

func normalizeDomainItem(raw string) (string, error) {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexAny(d, "/?#"); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" || !domainItemRe.MatchString(d) {
		return "", fmt.Errorf("无效域名: %s", raw)
	}
	return d, nil
}

func domainListKeys(list string) (key, other string, err error) {
	switch list {
	case "block":
		return "blocked_domains", "direct_domains", nil
	case "direct":
		return "direct_domains", "blocked_domains", nil
	default:
		return "", "", fmt.Errorf("list 必须为 block 或 direct")
	}
}

// DomainAdd adds normalized domains to block or direct list (removing them from the opposite list).
func (o StateOps) DomainAdd(ctx context.Context, list string, domains []string) ([]string, error) {
	key, other, err := domainListKeys(list)
	if err != nil {
		return nil, err
	}
	clean := make([]string, 0, len(domains))
	addSet := map[string]bool{}
	for _, raw := range domains {
		d, err := normalizeDomainItem(raw)
		if err != nil {
			return nil, err
		}
		if !addSet[d] {
			addSet[d] = true
			clean = append(clean, d)
		}
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("未提供有效域名")
	}
	unlock, err := o.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return nil, err
	}
	existing := map[string]bool{}
	for _, v := range stringSlice(st[key]) {
		existing[v] = true
	}
	for _, d := range clean {
		existing[d] = true
	}
	merged := make([]string, 0, len(existing))
	for d := range existing {
		merged = append(merged, d)
	}
	sort.Strings(merged)
	st[key] = toAnySlice(merged)

	var keptOther []string
	for _, v := range stringSlice(st[other]) {
		if !addSet[v] {
			keptOther = append(keptOther, v)
		}
	}
	st[other] = toAnySlice(keptOther)
	if err := o.commit(ctx, st, true); err != nil {
		return nil, err
	}
	return clean, nil
}

// DomainDel deletes domains by 1-based indices or clears the entire list.
func (o StateOps) DomainDel(ctx context.Context, list string, all bool, indices []int) error {
	key, _, err := domainListKeys(list)
	if err != nil {
		return err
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
	if all {
		st[key] = []any{}
		return o.commit(ctx, st, true)
	}
	items := stringSlice(st[key])
	drop := map[int]bool{}
	for _, idx := range indices {
		if idx < 1 || idx > len(items) {
			return fmt.Errorf("域名序号无效: %d", idx)
		}
		drop[idx-1] = true
	}
	var kept []string
	for i, d := range items {
		if !drop[i] {
			kept = append(kept, d)
		}
	}
	st[key] = toAnySlice(kept)
	return o.commit(ctx, st, true)
}

// RuleAddOptions defines a remote routing rule-set entry.
type RuleAddOptions struct {
	Name     string
	URL      string
	Action   string
	Format   string
	Interval string
}

// RuleAdd adds a remote routing rule-set and applies config.
func (o StateOps) RuleAdd(ctx context.Context, opts RuleAddOptions) error {
	if !ruleTagRe.MatchString(opts.Name) || opts.Name == "geoip-cn" {
		return fmt.Errorf("规则集名称无效或与内置标签冲突")
	}
	u, err := url.Parse(opts.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("规则集地址必须为 HTTPS URL")
	}
	if opts.Action != "direct" && opts.Action != "block" {
		return fmt.Errorf("action 必须为 direct 或 block")
	}
	if opts.Format != "source" && opts.Format != "binary" {
		return fmt.Errorf("format 必须为 source 或 binary")
	}
	interval := opts.Interval
	if interval == "" {
		interval = "1d"
	}
	if !intervalRe.MatchString(interval) {
		return fmt.Errorf("update_interval 格式无效")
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
	for _, rs := range records(st, "routing_rule_sets") {
		if str(rs, "tag") == opts.Name {
			return fmt.Errorf("规则集已存在: %s", opts.Name)
		}
	}
	sets, _ := st["routing_rule_sets"].([]any)
	st["routing_rule_sets"] = append(sets, object{
		"tag":             opts.Name,
		"url":             opts.URL,
		"action":          opts.Action,
		"format":          opts.Format,
		"update_interval": interval,
	})
	return o.commit(ctx, st, true)
}

// RuleDel deletes a routing rule-set by 1-based index and applies config.
func (o StateOps) RuleDel(ctx context.Context, index int) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	sets := records(st, "routing_rule_sets")
	if index < 1 || index > len(sets) {
		return fmt.Errorf("规则集序号无效: %d", index)
	}
	kept := make([]any, 0, len(sets)-1)
	for i, rs := range sets {
		if i != index-1 {
			kept = append(kept, rs)
		}
	}
	st["routing_rule_sets"] = kept
	return o.commit(ctx, st, true)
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

// FormatNodesTable formats state nodes as an aligned CJK-aware table.
func FormatNodesTable(st object) string {
	nodes := records(st, "nodes")
	if len(nodes) == 0 {
		return "（暂无节点）\n"
	}
	pool := map[string]object{}
	for _, l := range records(st, "landings") {
		pool[str(l, "id")] = l
	}
	rows := make([][]string, 0, len(nodes))
	for i, n := range nodes {
		out := "直出"
		if str(n, "outbound_type") == "landing" {
			disp := str(pool[str(n, "landing_id")], "display")
			if disp == "" {
				disp = str(n, "landing_id")
			}
			out = "落地:" + disp
			if bak := str(n, "backup_landing_id"); bak != "" {
				bdisp := str(pool[bak], "display")
				if bdisp == "" {
					bdisp = bak
				}
				out += " (备:" + bdisp + ")"
			}
		}
		if schema.Protocol(str(n, "type")) == "ss2022" && n["block_cn"] == true {
			out += " [禁CN]"
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), str(n, "name"), str(n, "type"), strconv.Itoa(port(n)), out})
	}
	return renderTable([]string{"序号", "名称", "类型", "端口", "出口"}, rows)
}

// FormatLandingsTable formats state landings as an aligned table.
func FormatLandingsTable(st object) string {
	landings := records(st, "landings")
	if len(landings) == 0 {
		return "（暂无落地）\n"
	}
	rows := make([][]string, 0, len(landings))
	for i, l := range landings {
		refs := referencingNodes(st, str(l, "id"))
		refText := "-"
		if len(refs) > 0 {
			refText = strings.Join(refs, ",")
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), str(l, "id"), str(l, "type"), str(l, "display"), fmt.Sprintf("%s:%d", str(l, "server"), port(l)), refText})
	}
	return renderTable([]string{"序号", "ID", "协议", "名称", "地址", "引用节点"}, rows)
}

// FormatUsersTable formats state users as an aligned table.
func FormatUsersTable(st object) string {
	users := records(st, "users")
	if len(users) == 0 {
		return "（暂无用户）\n"
	}
	rows := make([][]string, 0, len(users))
	for i, u := range users {
		status := "启用"
		if !schema.IsUserEnabled(u) {
			status = "禁用"
		}
		uid := str(u, "uuid")
		if len(uid) > 13 {
			uid = uid[:8] + "…"
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), str(u, "name"), status, uid})
	}
	return renderTable([]string{"序号", "用户名", "状态", "UUID"}, rows)
}

// FormatRulesTable formats blocked domains, direct domains, and remote rule-sets.
func FormatRulesTable(st object) string {
	var b strings.Builder
	b.WriteString("[屏蔽域名]\n")
	if items := stringSlice(st["blocked_domains"]); len(items) == 0 {
		b.WriteString("（无）\n")
	} else {
		for i, d := range items {
			fmt.Fprintf(&b, "  %d) %s\n", i+1, d)
		}
	}
	b.WriteString("\n[直连域名]\n")
	if items := stringSlice(st["direct_domains"]); len(items) == 0 {
		b.WriteString("（无）\n")
	} else {
		for i, d := range items {
			fmt.Fprintf(&b, "  %d) %s\n", i+1, d)
		}
	}
	b.WriteString("\n[Rule Set]\n")
	sets := records(st, "routing_rule_sets")
	if len(sets) == 0 {
		b.WriteString("（无）\n")
	} else {
		rows := make([][]string, 0, len(sets))
		for i, rs := range sets {
			rows = append(rows, []string{strconv.Itoa(i + 1), str(rs, "tag"), str(rs, "action"), str(rs, "format"), str(rs, "update_interval"), str(rs, "url")})
		}
		b.WriteString(renderTable([]string{"序号", "名称", "动作", "格式", "周期", "URL"}, rows))
	}
	return b.String()
}

func stringSlice(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func toAnySlice(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

func displayWidth(s string) int {
	w := 0
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r >= 0x1100 && (r <= 0x115f || r == 0x2329 || r == 0x232a ||
			(r >= 0x2e80 && r <= 0xa4cf && r != 0x303f) ||
			(r >= 0xac00 && r <= 0xd7a3) ||
			(r >= 0xf900 && r <= 0xfaff) ||
			(r >= 0xfe10 && r <= 0xfe19) ||
			(r >= 0xfe30 && r <= 0xfe6f) ||
			(r >= 0xff00 && r <= 0xff60) ||
			(r >= 0xffe0 && r <= 0xffe6) ||
			(r >= 0x1f300 && r <= 0x1faff) ||
			(r >= 0x20000 && r <= 0x3fffd)) {
			w += 2
		} else {
			w++
		}
	}
	return w
}

func padRight(s string, width int) string {
	pad := width - displayWidth(s)
	if pad <= 0 {
		return s
	}
	return s + strings.Repeat(" ", pad)
}

func renderTable(headers []string, rows [][]string) string {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = displayWidth(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if w := displayWidth(c); w > widths[i] {
				widths[i] = w
			}
		}
	}
	var b strings.Builder
	writeRow := func(cols []string) {
		for i, c := range cols {
			if i > 0 {
				b.WriteString("  ")
			}
			if i == len(cols)-1 {
				b.WriteString(c)
			} else {
				b.WriteString(padRight(c, widths[i]))
			}
		}
		b.WriteByte('\n')
	}
	writeRow(headers)
	for _, r := range rows {
		writeRow(r)
	}
	return b.String()
}
