package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	landingpkg "github.com/showcode1024/singbox-auto/singbox-plus/internal/landing"
)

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
// When rawJSON is empty, only the display label is updated without restarting sing-box.
func (o StateOps) LandingEdit(ctx context.Context, index int, rawJSON []byte, display string) error {
	if len(bytes.TrimSpace(rawJSON)) == 0 {
		trimmed := strings.TrimSpace(display)
		if trimmed == "" {
			return fmt.Errorf("显示名称不能为空")
		}
		if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) > 160 || strings.IndexFunc(display, unicode.IsControl) >= 0 {
			return fmt.Errorf("显示名称须为 1–160 个字符，不能包含控制字符")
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
		landings[index-1]["display"] = trimmed
		raw := make([]any, len(landings))
		for i, l := range landings {
			raw[i] = l
		}
		st["landings"] = raw
		return o.commit(ctx, st, false)
	}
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
