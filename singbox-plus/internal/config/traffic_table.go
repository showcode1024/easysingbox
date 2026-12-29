package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/v2stats"
)

func trafficBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	value := float64(n)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		value /= 1024
		if value < 1024 {
			return fmt.Sprintf("%.2f %s", value, unit)
		}
	}
	return fmt.Sprintf("%.2f EiB", value)
}

// FormatTrafficTable keeps each accounting dimension separate to avoid double counting.
func FormatTrafficTable(st object, stats []v2stats.Stat) string {
	names := map[string]string{}
	for _, u := range records(st, "users") {
		if key := str(u, "stats_key"); key != "" {
			names["user>>>"+key] = str(u, "name")
		}
	}
	for _, n := range records(st, "nodes") {
		names["inbound>>>"+str(n, "tag")] = str(n, "name")
		names["outbound>>>"+paths.FailoverPrefix+str(n, "tag")] = str(n, "name") + "（主备）"
	}
	for _, l := range records(st, "landings") {
		names["outbound>>>"+paths.OutboundPrefix+str(l, "id")] = str(l, "display")
	}
	counters := map[string]model.Counter{}
	for _, stat := range stats {
		key, dir, ok := strings.Cut(stat.Name, ">>>traffic>>>")
		if !ok || stat.Value < 0 {
			continue
		}
		c := counters[key]
		switch dir {
		case "uplink":
			c.Up += stat.Value
		case "downlink":
			c.Down += stat.Value
		default:
			continue
		}
		counters[key] = c
	}
	var b strings.Builder
	for _, group := range []struct{ key, label string }{{"user", "用户"}, {"inbound", "入站"}, {"outbound", "出站"}} {
		var keys []string
		for key := range counters {
			if strings.HasPrefix(key, group.key+">>>") {
				keys = append(keys, key)
			}
		}
		if len(keys) == 0 {
			continue
		}
		sort.Strings(keys)
		var rows [][]string
		for _, key := range keys {
			name := names[key]
			if name == "" {
				name = strings.TrimPrefix(key, group.key+">>>")
			}
			c := counters[key]
			rows = append(rows, []string{name, trafficBytes(c.Up), trafficBytes(c.Down), trafficBytes(c.Up + c.Down)})
		}
		b.WriteString(renderTable([]string{group.label, "上传", "下载", "合计"}, rows))
		b.WriteByte('\n')
	}
	if b.Len() == 0 {
		return "暂无流量记录。\n"
	}
	return "当前核心运行期间的流量（重启后重新计数）\n" + b.String()
}
