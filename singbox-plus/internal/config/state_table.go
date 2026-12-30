package config

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/failover"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
)

// FormatNodesTable formats state nodes as an aligned CJK-aware table.
func FormatNodesTable(st object) string {
	nodes := records(st, "nodes")
	if len(nodes) == 0 {
		return "（暂无节点）\n"
	}
	pool := map[string]object{}
	var status failover.Snapshot
	for _, l := range records(st, "landings") {
		pool[str(l, "id")] = l
	}
	rows := make([][]string, 0, len(nodes))
	for i, n := range nodes {
		out := "直出"
		if protocol(n) == "forward" {
			out = fmt.Sprintf("转发:%s:%d", str(n, "target"), targetPort(n))
		} else if str(n, "outbound_type") == "landing" {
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
				out += " (备:" + bdisp + ") " + status.Summary(str(n, "tag"), str(n, "landing_id"), bak)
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
		disp := str(l, "display")
		if disp == "" {
			disp = fmt.Sprintf("%s:%d", str(l, "server"), port(l))
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), disp, str(l, "type"), fmt.Sprintf("%s:%d", str(l, "server"), port(l)), refText})
	}
	return renderTable([]string{"序号", "名称", "协议", "地址", "引用节点"}, rows)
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
