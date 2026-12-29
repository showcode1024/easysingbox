package failover

import (
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
)

// Snapshot reads once per listing or sync, only for nodes with a backup.
type Snapshot struct {
	groups map[string]GroupStatus
	issue  string
}

func (s *Snapshot) load() {
	s.groups = make(map[string]GroupStatus)
	s.issue = "暂无探测结果"
	f, err := os.Open(paths.FailoverStatus())
	if err != nil {
		return
	}
	defer f.Close()
	var status StatusFile
	if json.NewDecoder(io.LimitReader(f, 4<<20)).Decode(&status) != nil || status.Error != "" {
		s.issue = "探测异常"
		return
	}
	if age := time.Since(time.Unix(status.CheckedAt, 0)); age < -5*time.Second || age > 6*DefaultInterval {
		s.issue = "探测已过期"
		return
	}
	for _, group := range status.Groups {
		s.groups[group.Tag] = group
	}
}

// Summary only exports the health and role, never the landing IDs or controller errors.
func (s *Snapshot) Summary(tag, primary, backup string) string {
	if s.groups == nil {
		s.load()
	}
	g, ok := s.groups[paths.FailoverPrefix+tag]
	if !ok || g.Primary != paths.OutboundPrefix+primary || g.Backup != paths.OutboundPrefix+backup {
		return s.issue
	}
	health := func(ok *bool) string {
		if ok == nil {
			return "未知"
		}
		if *ok {
			return "正常"
		}
		return "异常"
	}
	selected := "未知"
	switch g.Selected {
	case g.Primary:
		selected = "主"
	case g.Backup:
		selected = "备"
	}
	text := "当前选中" + selected + "（主" + health(g.PrimaryOK) + "，备" + health(g.BackupOK) + "）"
	if g.AllDown {
		text = "主备均不可用"
	}
	if g.LastSwitchAt > 0 {
		text += " · 上次切换 " + time.Unix(g.LastSwitchAt, 0).UTC().Format("01-02 15:04 UTC")
	}
	return text
}
