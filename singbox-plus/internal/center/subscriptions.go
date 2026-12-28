package center

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

var (
	namePlaceholderRe  = regexp.MustCompile(`\{\{(server|inbound|username|index)\}\}`)
	clashPlaceholderRe = regexp.MustCompile(`\{\{(proxies|proxy_names|subscription_name|group_name|proxy_groups|rules)\}\}`)
)

type subUser struct {
	id, name, uuid, tuic, ss, snell, token, subName string
	enabled, subEnabled                             bool
	subExpires                                      int64
}

func (s *Store) loadSubUser(q querier, where string, arg any) (*subUser, error) {
	var u subUser
	var en, subEn int
	err := q.QueryRow(
		"SELECT id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,subscription_token,subscription_name,subscription_enabled,subscription_expires_at FROM users WHERE "+where,
		arg,
	).Scan(&u.id, &u.name, &u.uuid, &u.tuic, &u.ss, &u.snell, &en, &u.token, &u.subName, &subEn, &u.subExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.enabled = en != 0
	u.subEnabled = subEn != 0
	return &u, nil
}

func (s *Store) subscriptionNodes(q querier, u *subUser) (proxies []map[string]any, links []string, missing []string) {
	proxies, links, missing = []map[string]any{}, []string{}, []string{}
	tmpl := DefaultNodeNameTemplate
	_ = q.QueryRow("SELECT value FROM settings WHERE key='node_name_template'").Scan(&tmpl)

	rows, err := q.Query(
		"SELECT n.id,n.name,n.inbounds FROM nodes n JOIN assignments a ON a.node_id=n.id WHERE a.user_id=? AND n.status='active' ORDER BY n.name,n.id",
		u.id,
	)
	if err != nil {
		return
	}
	defer rows.Close()
	labels := map[string]bool{}
	for rows.Next() {
		var nid, nname, ibRaw string
		if rows.Scan(&nid, &nname, &ibRaw) != nil {
			continue
		}
		var ibs []model.InboundInfo
		_ = json.Unmarshal([]byte(ibRaw), &ibs)
		if len(ibs) == 0 {
			missing = append(missing, nname)
			continue
		}
		for idx, ib := range ibs {
			kind := schema.Protocol(ib.Type)
			if _, ok := schema.Protocols[kind]; !ok {
				continue
			}
			if ib.Server == "" || (kind == "vless" && (ib.SNI == "" || ib.PublicKey == "")) || (kind == "tuic" && ib.SNI == "") || (kind == "ss2022" && ib.ServerKey == "") || (kind == "snell" && ib.PSK == "") {
				missing = append(missing, nname+" / "+ib.Name)
				continue
			}
			label := namePlaceholderRe.ReplaceAllStringFunc(tmpl, func(m string) string {
				switch m {
				case "{{server}}":
					return nname
				case "{{inbound}}":
					return ib.Name
				case "{{username}}":
					return u.name
				case "{{index}}":
					return strconv.Itoa(idx + 1)
				}
				return m
			})
			if labels[label] {
				suffix := nid
				if len(suffix) > 6 {
					suffix = suffix[len(suffix)-6:]
				}
				label = fmt.Sprintf("%s · %s-%d", label, suffix, idx+1)
			}
			labels[label] = true
			cleanSrv := strings.Trim(ib.Server, "[]")
			host := cleanSrv
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			escLabel := url.PathEscape(label)
			switch kind {
			case "ss2022":
				method := ib.Method
				if method == "" {
					method = paths.SS2022Method
				}
				combined := ib.ServerKey + ":" + u.ss
				proxies = append(proxies, map[string]any{"name": label, "type": "ss", "server": cleanSrv, "port": ib.Port, "cipher": method, "password": combined, "udp": true})
				links = append(links, fmt.Sprintf("ss://%s:%s@%s:%d#%s", method, url.QueryEscape(combined), host, ib.Port, escLabel))
			case "snell":
				proxies = append(proxies, map[string]any{"name": label, "type": "snell", "server": cleanSrv, "port": ib.Port, "psk": ib.PSK, "userkey": u.snell, "version": paths.SnellVersion, "mode": paths.SnellMode, "udp": true, "reuse": true})
				links = append(links, fmt.Sprintf("snell://%s@%s:%d?version=%d&reuse=true&mode=%s&userkey=%s#%s", url.QueryEscape(ib.PSK), host, ib.Port, paths.SnellVersion, paths.SnellMode, url.QueryEscape(u.snell), escLabel))
			case "vless":
				proxies = append(proxies, map[string]any{"name": label, "type": "vless", "server": cleanSrv, "port": ib.Port, "uuid": u.uuid, "network": "tcp", "udp": true, "tls": true, "flow": "xtls-rprx-vision", "servername": ib.SNI, "client-fingerprint": "chrome", "reality-opts": map[string]string{"public-key": ib.PublicKey, "short-id": ib.ShortID}})
				links = append(links, fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s", u.uuid, host, ib.Port, url.QueryEscape(ib.SNI), url.QueryEscape(ib.PublicKey), url.QueryEscape(ib.ShortID), escLabel))
			case "tuic":
				insecure := "0"
				if ib.SkipCertVerify {
					insecure = "1"
				}
				proxies = append(proxies, map[string]any{"name": label, "type": "tuic", "server": cleanSrv, "port": ib.Port, "uuid": u.uuid, "password": u.tuic, "sni": ib.SNI, "alpn": []string{"h3"}, "skip-cert-verify": ib.SkipCertVerify, "congestion-controller": "bbr", "udp-relay-mode": "native"})
				links = append(links, fmt.Sprintf("tuic://%s:%s@%s:%d?congestion_control=bbr&alpn=h3&sni=%s&allow_insecure=%s#%s", u.uuid, url.QueryEscape(u.tuic), host, ib.Port, url.QueryEscape(ib.SNI), insecure, escLabel))
			}
		}
	}
	return
}

func (s *Store) subscriptionMeta(q querier, u *subUser, qi quotaInfo) map[string]any {
	proxies, _, missing := s.subscriptionNodes(q, u)
	subPath := "/sub/" + u.token
	return map[string]any{
		"id":                      u.id,
		"name":                    u.name,
		"enabled":                 u.enabled,
		"quota_bytes":             qi.QuotaBytes,
		"quota_period":            qi.QuotaPeriod,
		"quota_up":                qi.QuotaUp,
		"quota_down":              qi.QuotaDown,
		"quota_used":              qi.QuotaUsed,
		"quota_blocked":           qi.QuotaBlocked,
		"quota_remaining":         qi.QuotaRemaining,
		"quota_reset":             qi.QuotaReset,
		"subscription_name":       u.subName,
		"subscription_enabled":    u.subEnabled,
		"subscription_expires_at": u.subExpires,
		"subscription_expired":    u.subExpires > 0 && u.subExpires <= time.Now().Unix(),
		"url":                     subPath,
		"clash":                   subPath + "/clash",
		"v2ray":                   subPath + "/v2ray",
		"nodes_count":             len(proxies),
		"missing":                 missing,
	}
}

// SubscriptionInfo fetches or updates subscription metadata for a user.
func (s *Store) SubscriptionInfo(uid, actor string, reset bool, data map[string]any) (map[string]any, error) {
	if !schema.UserIDRe.MatchString(uid) {
		return nil, apiErr(400, "用户 ID 不合法")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	u, err := s.loadSubUser(tx, "id=?", uid)
	if err != nil || u == nil {
		return nil, apiErr(404, "用户不存在")
	}
	if data != nil {
		if rawName, ok := data["subscription_name"].(string); ok {
			title, err := cleanText(rawName, "订阅名称", 1, 80)
			if err != nil {
				return nil, err
			}
			u.subName = title
		}
		if b, ok := data["subscription_enabled"].(bool); ok {
			u.subEnabled = b
		}
		if rawExp, exists := data["subscription_expires_at"]; exists && rawExp != nil {
			exp, ok := asInt64(rawExp)
			if !ok || exp < 0 || exp > 253402300799 {
				return nil, apiErr(400, "订阅到期时间不合法")
			}
			u.subExpires = exp
		}
		subEn := 0
		if u.subEnabled {
			subEn = 1
		}
		_, _ = tx.Exec("UPDATE users SET subscription_name=?,subscription_enabled=?,subscription_expires_at=? WHERE id=?", u.subName, subEn, u.subExpires, uid)
		auditLog(tx, actor, "user.subscription.update", u.name+"：更新订阅设置")
	}
	if reset {
		u.token = randomToken()
		_, _ = tx.Exec("UPDATE users SET subscription_token=? WHERE id=?", u.token, uid)
		auditLog(tx, actor, "user.subscription.reset", u.name)
	}
	offset := s.tzOffset(tx)
	quotas, _ := s.quotaValues(tx, offset, uid)
	meta := s.subscriptionMeta(tx, u, quotas[uid])
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return meta, nil
}

// ListSubscriptions returns subscription metadata for all users.
func (s *Store) ListSubscriptions() (map[string]any, error) {
	offset := s.tzOffset(s.DB)
	quotas, err := s.quotaValues(s.DB, offset, "")
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query("SELECT id FROM users ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		if u, _ := s.loadSubUser(s.DB, "id=?", id); u != nil {
			out = append(out, s.subscriptionMeta(s.DB, u, quotas[id]))
		}
	}
	return map[string]any{"subscriptions": out}, nil
}

func negotiateFormat(kind, userAgent, accept string) (string, error) {
	if kind != "" && kind != "auto" && kind != "clash" && kind != "v2ray" {
		return "", apiErr(400, "订阅格式必须为 auto、clash 或 v2ray")
	}
	if kind == "clash" || kind == "v2ray" {
		return kind, nil
	}
	ua := strings.ToLower(userAgent)
	if strings.Contains(ua, "v2ray") {
		return "v2ray", nil
	}
	if strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") || strings.Contains(ua, "stash") {
		return "clash", nil
	}
	ac := strings.ToLower(accept)
	if strings.Contains(ac, "text/yaml") || strings.Contains(ac, "application/yaml") || strings.Contains(ac, "application/x-yaml") {
		return "clash", nil
	}
	return "v2ray", nil
}

// RenderSubscription builds a Clash YAML or V2Ray Base64 payload for a subscription token.
func (s *Store) RenderSubscription(token, kind, userAgent, accept string) ([]byte, string, map[string]string, error) {
	format, err := negotiateFormat(kind, userAgent, accept)
	if err != nil {
		return nil, "", nil, err
	}
	u, err := s.loadSubUser(s.DB, "subscription_token=?", token)
	if err != nil || u == nil {
		return nil, "", nil, apiErr(404, "订阅不存在")
	}
	if !u.subEnabled {
		return nil, "", nil, apiErr(403, "订阅已停用")
	}
	if u.subExpires > 0 && u.subExpires <= time.Now().Unix() {
		return nil, "", nil, apiErr(403, "订阅已过期")
	}
	offset := s.tzOffset(s.DB)
	quotas, _ := s.quotaValues(s.DB, offset, u.id)
	qi := quotas[u.id]
	if !u.enabled {
		return nil, "", nil, apiErr(403, "用户已停用")
	}
	if qi.QuotaBlocked {
		return nil, "", nil, apiErr(403, "流量额度已用尽")
	}
	proxies, links, _ := s.subscriptionNodes(s.DB, u)
	if len(proxies) == 0 {
		return nil, "", nil, apiErr(409, "没有可导出的节点，请授权服务器并同步订阅信息")
	}
	var body []byte
	var ct, ext string
	if format == "clash" {
		groupName := "PROXY"
		usedNames := map[string]bool{}
		proxyNames := make([]string, 0, len(proxies))
		proxyLines := make([]string, 0, len(proxies))
		for _, p := range proxies {
			n, _ := p["name"].(string)
			usedNames[n] = true
			proxyNames = append(proxyNames, n)
			b, _ := json.Marshal(p)
			proxyLines = append(proxyLines, "  - "+string(b))
		}
		for i := 2; usedNames[groupName]; i++ {
			groupName = fmt.Sprintf("PROXY%d", i)
		}
		groupJSON, _ := json.Marshal(map[string]any{"name": groupName, "type": "select", "proxies": proxyNames})
		namesJSON, _ := json.Marshal(proxyNames)
		subNameJSON, _ := json.Marshal(u.subName)
		groupNameJSON, _ := json.Marshal(groupName)
		ruleJSON, _ := json.Marshal("MATCH," + groupName)
		tmpl := DefaultClashTemplate
		_ = s.DB.QueryRow("SELECT value FROM settings WHERE key='clash_template'").Scan(&tmpl)
		rendered := clashPlaceholderRe.ReplaceAllStringFunc(tmpl, func(m string) string {
			switch m {
			case "{{proxies}}":
				return strings.Join(proxyLines, "\n")
			case "{{proxy_names}}":
				return string(namesJSON)
			case "{{subscription_name}}":
				return string(subNameJSON)
			case "{{group_name}}":
				return string(groupNameJSON)
			case "{{proxy_groups}}":
				return "  - " + string(groupJSON)
			case "{{rules}}":
				return "  - " + string(ruleJSON)
			}
			return m
		})
		body = []byte(strings.TrimRight(rendered, "\r\n") + "\n")
		ct = "text/yaml; charset=utf-8"
		ext = "yaml"
	} else {
		raw := strings.Join(links, "\n") + "\n"
		body = []byte(base64.StdEncoding.EncodeToString([]byte(raw)))
		ct = "text/plain; charset=utf-8"
		ext = "txt"
	}
	userinfo := fmt.Sprintf("upload=%d; download=%d", qi.QuotaUp, qi.QuotaDown)
	if qi.QuotaBytes > 0 {
		userinfo += fmt.Sprintf("; total=%d", qi.QuotaBytes)
	}
	if u.subExpires > 0 {
		userinfo += fmt.Sprintf("; expire=%d", u.subExpires)
	}
	headers := map[string]string{
		"Subscription-Userinfo":   userinfo,
		"Profile-Title":           "base64:" + base64.StdEncoding.EncodeToString([]byte(u.subName)),
		"Vary":                    "User-Agent, Accept",
		"profile-update-interval": "6",
		"Content-Disposition":     fmt.Sprintf(`attachment; filename="subscription.%s"; filename*=UTF-8''%s.%s`, ext, url.PathEscape(u.subName), ext),
	}
	return body, ct, headers, nil
}
