package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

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
	Type          string
	Port          int
	Landing       string
	Backup        string
	PSK           string
	BlockCN       bool
	UseDefaultPSK bool
}

func nodeNameBase(st object, kind, outbound string) string {
	flag := str(st, "flag")
	loc := str(st, "loc")
	base := kind
	if flag != "" || loc != "" {
		base = flag + loc + "-" + kind
	}
	if outbound == "landing" {
		base += "-relay"
	}
	return base
}

func makeNodeName(st object, kind, outbound string) string {
	base := nodeNameBase(st, kind, outbound)
	used := map[string]bool{}
	for _, n := range records(st, "nodes") {
		used[str(n, "name")] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

func findLanding(st object, id string) object {
	for _, l := range records(st, "landings") {
		if str(l, "id") == id {
			return l
		}
	}
	return nil
}

var generatedNodeTag = regexp.MustCompile(`^(vless|tuic|ss2022|snell)-(direct|relay)-[0-9]+(-[0-9a-f]{6})?$`)

func nodeTag(st object, nodeType string, port int, ignore string) string {
	base := fmt.Sprintf("%s-%d", nodeType, port)
	for _, n := range records(st, "nodes") {
		if str(n, "tag") == base && base != ignore {
			suffix, _ := randomHex(3)
			return base + "-" + suffix
		}
	}
	return base
}

// NodeAdd appends a new inbound node and applies config.
func (o StateOps) NodeAdd(ctx context.Context, opts NodeAddOptions) (object, error) {
	nodes, err := o.NodeAddBatch(ctx, []NodeAddOptions{opts})
	if err != nil {
		return nil, err
	}
	return nodes[0], nil
}

// NodeAddBatch validates all new nodes against the same state and applies once.
func (o StateOps) NodeAddBatch(ctx context.Context, opts []NodeAddOptions) ([]object, error) {
	if len(opts) == 0 {
		return nil, fmt.Errorf("未指定节点")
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
	if err := schema.ValidateUsers(st["users"], st["management"] != nil); err != nil {
		return nil, err
	}
	added := make([]object, 0, len(opts))
	for _, opt := range opts {
		node, err := appendNode(st, opt)
		if err != nil {
			return nil, err
		}
		added = append(added, node)
	}
	if err := o.commit(ctx, st, true); err != nil {
		return nil, err
	}
	return added, nil
}

func appendNode(st object, opts NodeAddOptions) (object, error) {
	spec, ok := schema.Protocols[opts.Type]
	if !ok {
		return nil, fmt.Errorf("不支持的协议类型: %s", opts.Type)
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
	node := object{
		"type":          nodeType,
		"protocol":      spec.Network,
		"name":          makeNodeName(st, opts.Type, outbound),
		"tag":           nodeTag(st, nodeType, opts.Port, ""),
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
		if psk == "" && opts.UseDefaultPSK {
			if def := str(st, "snell_psk"); def != "" && schema.IsValidSnellPSK(def) {
				psk = def
			}
		}
		if psk == "" {
			var err error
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
	return node, nil
}

// NodeEditOptions defines optional mutations on an existing 1-based node index.
type NodeEditOptions struct {
	Index     int
	Name      string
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
	if opts.Outbound != "" && opts.Outbound != "direct" && opts.Outbound != "landing" {
		return fmt.Errorf("出口模式必须为 direct 或 landing")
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
	nodes := records(st, "nodes")
	if opts.Index < 1 || opts.Index > len(nodes) {
		return fmt.Errorf("节点序号无效: %d", opts.Index)
	}
	node := nodes[opts.Index-1]
	oldType, oldPort := str(node, "type"), port(node)
	kind := schema.Protocol(oldType)
	spec := schema.Protocols[kind]
	if opts.Name != "" {
		name := strings.TrimSpace(opts.Name)
		if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 160 || strings.IndexFunc(opts.Name, unicode.IsControl) >= 0 {
			return fmt.Errorf("节点名称须为 1–160 个字符，不能包含控制字符")
		}
		for i, other := range nodes {
			if i != opts.Index-1 && str(other, "name") == name {
				return fmt.Errorf("节点名称已存在: %s", name)
			}
		}
		node["name"], node["custom_name"] = name, true
	}
	if opts.Port != 0 {
		if err := checkPortInState(st, opts.Port, spec.Network, str(node, "tag")); err != nil {
			return err
		}
		node["port"] = opts.Port
	}
	if opts.SNI != "" {
		if kind != "tuic" && kind != "vless" {
			return fmt.Errorf("仅 VLESS 和 TUIC 节点支持 SNI")
		}
		if !schema.IsValidSNI(opts.SNI) {
			return fmt.Errorf("SNI 格式无效: %s", opts.SNI)
		}
		node["sni"] = opts.SNI
	}
	if opts.PSK != "" {
		if kind != "snell" || !schema.IsValidSnellPSK(opts.PSK) {
			return fmt.Errorf("Snell PSK 无效或节点不是 Snell")
		}
		node["psk"] = opts.PSK
	}
	if opts.SS2022Key != "" {
		if kind != "ss2022" {
			return fmt.Errorf("仅 SS-2022 节点支持 SS-2022 服务端密钥")
		}
		if !schema.IsValidSS2022Pass(opts.SS2022Key) {
			return fmt.Errorf("SS-2022 服务端密钥无效")
		}
		node["ss2022_pass"] = opts.SS2022Key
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
	tag, newType := str(node, "tag"), str(node, "type")
	if newType != oldType && node["custom_name"] != true {
		// Older states have no marker. Only rename a known generated label.
		oldBase := nodeNameBase(st, kind, "direct")
		auto := regexp.MustCompile("^" + regexp.QuoteMeta(oldBase) + `(-relay)?(-[0-9]+)?$`)
		if auto.MatchString(str(node, "name")) {
			node["name"] = ""
			node["name"] = makeNodeName(st, kind, str(node, "outbound_type"))
		}
	}
	if (port(node) != oldPort || newType != oldType) && generatedNodeTag.MatchString(tag) {
		node["tag"] = nodeTag(st, newType, port(node), tag)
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
