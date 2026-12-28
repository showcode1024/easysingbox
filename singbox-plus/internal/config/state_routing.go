package config

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	domainItemRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	ruleTagRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	intervalRe   = regexp.MustCompile(`^[1-9][0-9]*[smhd]$`)
)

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
