package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/agent"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/config"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/fsutil"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
)

func parseIndices(raw string) ([]int, error) {
	raw = strings.ReplaceAll(raw, ",", " ")
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return nil, fmt.Errorf("未指定序号")
	}
	seen := map[int]bool{}
	var out []int
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("无效序号: %s", f)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

func runState(args []string) int {
	setPrivateUmask()
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: singbox-plus state <init|validate|list-nodes|list-landings|list-users|list-rules|check-port|next-port|node-add|node-add-batch|node-edit|node-del|landing-add|landing-edit|landing-del|user-add|user-edit|user-del|domain-add|domain-del|rule-add|rule-del|set-ip> [flags]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("state "+sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	statePath := fs.String("state", paths.StateFile(), "sb.json path")
	ctx := context.Background()
	ops := func() config.StateOps {
		return config.StateOps{StatePath: *statePath, NewMgr: stateManager}
	}
	// StateOps has released the configuration lock when these calls return.
	notify := func() {
		if *statePath == paths.StateFile() {
			agent.NotifySync(ctx, paths.AgentSocket())
		}
	}
	printJSON := func(v any) int {
		b, err := json.Marshal(v)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(string(b))
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	switch sub {
	case "init":
		var o config.InitOptions
		fs.BoolVar(&o.Defaults, "defaults", false, "use preset defaults")
		fs.StringVar(&o.ServerIP, "server-ip", "", "public IP or host")
		fs.StringVar(&o.IPVersion, "ip-version", "ipv4", "ipv4 or ipv6")
		fs.StringVar(&o.Country, "country", "", "country code")
		fs.StringVar(&o.Flag, "flag", "", "emoji flag")
		fs.StringVar(&o.Loc, "loc", "", "location label")
		fs.StringVar(&o.SNI, "sni", "", "default SNI")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if _, err := ops().Init(ctx, o); err != nil {
			return fail(err)
		}
		return 0
	case "validate":
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().Validate(); err != nil {
			return fail(err)
		}
		return 0
	case "list-nodes", "list-landings", "list-users", "list-rules":
		asJSON := fs.Bool("json", false, "emit JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		st, err := fsutil.ReadJSONMap(*statePath, int64(paths.DefaultMaxBody*4))
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			switch sub {
			case "list-nodes":
				return printJSON(st["nodes"])
			case "list-landings":
				return printJSON(st["landings"])
			case "list-users":
				return printJSON(st["users"])
			case "list-rules":
				return printJSON(map[string]any{
					"blocked_domains":   st["blocked_domains"],
					"direct_domains":    st["direct_domains"],
					"routing_rule_sets": st["routing_rule_sets"],
				})
			}
		}
		switch sub {
		case "list-nodes":
			fmt.Print(config.FormatNodesTable(st))
		case "list-landings":
			fmt.Print(config.FormatLandingsTable(st))
		case "list-users":
			fmt.Print(config.FormatUsersTable(st))
		case "list-rules":
			fmt.Print(config.FormatRulesTable(st))
		}
		return 0
	case "check-port":
		port := fs.Int("port", 0, "port number")
		proto := fs.String("proto", "tcp", "tcp|udp|tcp+udp")
		ignoreTag := fs.String("ignore-tag", "", "ignore existing node tag")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().CheckPort(*port, *proto, *ignoreTag); err != nil {
			return fail(err)
		}
		return 0
	case "next-port":
		start := fs.Int("start", paths.MinNodePort, "starting port")
		proto := fs.String("proto", "tcp", "tcp|udp|tcp+udp")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		p, err := ops().NextPort(*start, *proto)
		if err != nil {
			return fail(err)
		}
		fmt.Println(p)
		return 0
	case "node-add-batch":
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		var batch []config.NodeAddOptions
		for _, arg := range fs.Args() {
			kind, raw, _ := strings.Cut(arg, "=")
			port, err := strconv.Atoi(raw)
			if err != nil {
				return fail(fmt.Errorf("节点参数应为 协议=端口: %s", arg))
			}
			batch = append(batch, config.NodeAddOptions{Type: kind, Port: port})
		}
		if _, err := ops().NodeAddBatch(ctx, batch); err != nil {
			return fail(err)
		}
		notify()
		return 0
	case "node-add":
		var o config.NodeAddOptions
		fs.StringVar(&o.Type, "type", "", "vless|tuic|ss2022|snell|forward")
		fs.IntVar(&o.Port, "port", 0, "listen port")
		fs.StringVar(&o.Proto, "proto", "", "forward protocol: tcp|udp|tcp+udp")
		fs.StringVar(&o.Target, "target", "", "forward destination IP or host")
		fs.IntVar(&o.TargetPort, "target-port", 0, "forward destination port")
		fs.StringVar(&o.Landing, "landing", "", "primary landing id")
		fs.StringVar(&o.Backup, "backup", "", "backup landing id")
		fs.StringVar(&o.SNI, "sni", "", "optional SNI override (vless|tuic)")
		fs.StringVar(&o.RealityPrivateKey, "private-key", "", "optional Reality private key override (vless)")
		fs.StringVar(&o.ShortID, "short-id", "", "optional Reality short_id override (vless)")
		fs.StringVar(&o.SS2022Key, "ss2022-key", "", "optional SS-2022 server key override (ss2022)")
		fs.StringVar(&o.PSK, "psk", "", "snell PSK")
		fs.BoolVar(&o.RandomKey, "random-key", false, "generate random per-node key(s)")
		blockCN := fs.Bool("block-cn", true, "block CN source IPs (ss2022, default true)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "block-cn" {
				v := *blockCN
				o.BlockCN = &v
			}
		})
		node, err := ops().NodeAdd(ctx, o)
		if err != nil {
			return fail(err)
		}
		if o.Type != "forward" {
			notify()
		}
		return printJSON(node)
	case "node-edit":
		var o config.NodeEditOptions
		fs.StringVar(&o.Name, "name", "", "new display name")
		blockCN := fs.String("block-cn", "", "true|false")
		fs.IntVar(&o.Index, "index", 0, "1-based node index")
		fs.IntVar(&o.Port, "port", 0, "new port")
		fs.StringVar(&o.Proto, "proto", "", "forward protocol: tcp|udp|tcp+udp")
		fs.StringVar(&o.Target, "target", "", "forward destination IP or host")
		fs.IntVar(&o.TargetPort, "target-port", 0, "forward destination port")
		fs.StringVar(&o.SNI, "sni", "", "new SNI")
		fs.StringVar(&o.ShortID, "short-id", "", "new Reality short_id (vless)")
		fs.BoolVar(&o.RandomShortID, "random-short-id", false, "generate random Reality short_id (vless)")
		fs.StringVar(&o.TUICPass, "tuic-pass", "", "new TUIC password (tuic)")
		fs.BoolVar(&o.RandomTUICPass, "random-tuic-pass", false, "generate random TUIC password (tuic)")
		fs.StringVar(&o.PSK, "psk", "", "new snell PSK")
		fs.BoolVar(&o.RandomPSK, "random-psk", false, "generate random snell PSK")
		fs.StringVar(&o.SS2022Key, "ss2022-key", "", "new SS-2022 server key")
		fs.BoolVar(&o.RandomSS2022Key, "random-ss2022-key", false, "generate random SS-2022 server key")
		fs.StringVar(&o.Outbound, "outbound", "", "direct|landing")
		fs.StringVar(&o.Landing, "landing", "", "primary landing id")
		fs.StringVar(&o.Backup, "backup", "", "backup landing id or none")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		portSet, targetPortSet := false, false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "port" {
				portSet = true
			}
			if f.Name == "target-port" {
				targetPortSet = true
			}
		})
		if portSet && o.Port == 0 {
			return fail(fmt.Errorf("新端口不能为 0"))
		}
		if targetPortSet && o.TargetPort == 0 {
			return fail(fmt.Errorf("新目标端口不能为 0"))
		}
		if *blockCN == "true" || *blockCN == "false" {
			v := *blockCN == "true"
			o.BlockCN = &v
		} else if *blockCN != "" {
			return fail(fmt.Errorf("--block-cn 必须为 true 或 false"))
		}
		if err := ops().NodeEdit(ctx, o); err != nil {
			return fail(err)
		}
		notify()
		return 0
	case "node-del":
		rawIdx := fs.String("indices", "", "comma-separated 1-based indices")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		indices, err := parseIndices(*rawIdx)
		if err != nil {
			return fail(err)
		}
		if err := ops().NodeDel(ctx, indices); err != nil {
			return fail(err)
		}
		notify()
		return 0
	case "landing-add":
		jsonStdin := fs.Bool("json-stdin", false, "read landing JSON from stdin")
		display := fs.String("display", "", "display label")
		if err := fs.Parse(args[1:]); err != nil || !*jsonStdin {
			return 2
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32*1024))
		if err != nil {
			return fail(err)
		}
		entry, err := ops().LandingAdd(ctx, raw, *display)
		if err != nil {
			return fail(err)
		}
		return printJSON(entry)
	case "landing-edit":
		index := fs.Int("index", 0, "1-based landing index")
		jsonStdin := fs.Bool("json-stdin", false, "read landing JSON from stdin")
		display := fs.String("display", "", "display label")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if !*jsonStdin && strings.TrimSpace(*display) == "" {
			return 2
		}
		var raw []byte
		if *jsonStdin {
			var err error
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 32*1024))
			if err != nil {
				return fail(err)
			}
		}
		if err := ops().LandingEdit(ctx, *index, raw, *display); err != nil {
			return fail(err)
		}
		return 0
	case "landing-del":
		index := fs.Int("index", 0, "1-based landing index")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().LandingDel(ctx, *index); err != nil {
			return fail(err)
		}
		return 0
	case "user-add":
		var in config.UserInput
		jsonStdin := fs.Bool("json-stdin", false, "read user JSON from stdin")
		fs.StringVar(&in.Name, "name", "", "username")
		fs.StringVar(&in.UUID, "uuid", "", "UUID")
		fs.StringVar(&in.TUICPass, "tuic-pass", "", "TUIC password")
		fs.StringVar(&in.SS2022Pass, "ss2022-pass", "", "SS-2022 user key")
		fs.StringVar(&in.SnellUserKey, "snell-userkey", "", "Snell userkey")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *jsonStdin {
			if err := json.NewDecoder(io.LimitReader(os.Stdin, 16*1024)).Decode(&in); err != nil {
				return fail(err)
			}
		}
		user, err := ops().UserAdd(ctx, in)
		if err != nil {
			return fail(err)
		}
		return printJSON(user)
	case "user-edit":
		var in config.UserInput
		index := fs.Int("index", 0, "1-based user index")
		jsonStdin := fs.Bool("json-stdin", false, "read user JSON from stdin")
		fs.StringVar(&in.Name, "name", "", "username")
		fs.StringVar(&in.UUID, "uuid", "", "UUID")
		fs.StringVar(&in.TUICPass, "tuic-pass", "", "TUIC password")
		fs.StringVar(&in.SS2022Pass, "ss2022-pass", "", "SS-2022 user key")
		fs.StringVar(&in.SnellUserKey, "snell-userkey", "", "Snell userkey")
		fs.BoolVar(&in.Reset, "reset", false, "reset all credentials")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *jsonStdin {
			if err := json.NewDecoder(io.LimitReader(os.Stdin, 16*1024)).Decode(&in); err != nil {
				return fail(err)
			}
		}
		if err := ops().UserEdit(ctx, *index, in); err != nil {
			return fail(err)
		}
		return 0
	case "user-del":
		index := fs.Int("index", 0, "1-based user index")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().UserDel(ctx, *index); err != nil {
			return fail(err)
		}
		return 0
	case "domain-add":
		list := fs.String("list", "", "block|direct")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		added, err := ops().DomainAdd(ctx, *list, fs.Args())
		if err != nil {
			return fail(err)
		}
		return printJSON(added)
	case "domain-del":
		list := fs.String("list", "", "block|direct")
		all := fs.Bool("all", false, "clear all entries")
		rawIdx := fs.String("indices", "", "comma-separated 1-based indices")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		var indices []int
		if !*all {
			var err error
			indices, err = parseIndices(*rawIdx)
			if err != nil {
				return fail(err)
			}
		}
		if err := ops().DomainDel(ctx, *list, *all, indices); err != nil {
			return fail(err)
		}
		return 0
	case "rule-add":
		var o config.RuleAddOptions
		fs.StringVar(&o.Name, "name", "", "rule set tag")
		fs.StringVar(&o.URL, "url", "", "HTTPS URL")
		fs.StringVar(&o.Action, "action", "", "direct|block")
		fs.StringVar(&o.Format, "format", "source", "source|binary")
		fs.StringVar(&o.Interval, "interval", "1d", "update interval")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().RuleAdd(ctx, o); err != nil {
			return fail(err)
		}
		return 0
	case "rule-del":
		index := fs.Int("index", 0, "1-based rule index")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().RuleDel(ctx, *index); err != nil {
			return fail(err)
		}
		return 0
	case "set-ip":
		ip := fs.String("ip", "", "public IP or host")
		ipVer := fs.String("ip-version", "ipv4", "ipv4|ipv6")
		country := fs.String("country", "", "country code")
		flag := fs.String("flag", "", "emoji flag")
		loc := fs.String("loc", "", "location label")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := ops().SetIP(ctx, *ip, *ipVer, *country, *flag, *loc); err != nil {
			return fail(err)
		}
		notify()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown state subcommand: %s\n", sub)
		return 2
	}
}
