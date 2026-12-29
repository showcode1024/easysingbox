package center

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

var anyPlaceholderRe = regexp.MustCompile(`\{\{(.*?)\}\}`)

func (s *Store) monthPeriod(today time.Time, selected string) (map[string]any, string, string, error) {
	latest := today.Format("2006-01")
	cutoff := today.AddDate(0, 0, -TrafficRetentionDays).Format("2006-01-02")
	var oldest sql.NullString
	_ = s.DB.QueryRow("SELECT MIN(date) FROM traffic_daily").Scan(&oldest)
	firstStr := today.Format("2006-01-02")
	if oldest.Valid {
		if oldest.String < cutoff {
			firstStr = cutoff
		} else if oldest.String < firstStr {
			firstStr = oldest.String
		}
	}
	firstDate, err := time.Parse("2006-01-02", firstStr)
	if err != nil {
		firstDate = today
	}
	firstIdx := firstDate.Year()*12 + int(firstDate.Month()) - 1
	lastIdx := today.Year()*12 + int(today.Month()) - 1
	months := make([]string, 0, lastIdx-firstIdx+1)
	valid := map[string]bool{}
	for idx := lastIdx; idx >= firstIdx; idx-- {
		m := fmt.Sprintf("%04d-%02d", idx/12, idx%12+1)
		months = append(months, m)
		valid[m] = true
	}
	if selected == "" || selected == "latest" {
		selected = latest
	}
	if !valid[selected] {
		return nil, "", "", apiErr(400, "该月份没有可查询的保留记录")
	}
	startDate, err := time.Parse("2006-01", selected)
	if err != nil {
		return nil, "", "", apiErr(400, "月份格式不正确")
	}
	startStr := startDate.Format("2006-01-02")
	endStr := startDate.AddDate(0, 1, 0).Format("2006-01-02")
	return map[string]any{
		"month":          selected,
		"months":         months,
		"latest_month":   latest,
		"start":          startStr,
		"end":            endStr,
		"partial":        startStr < cutoff,
		"retained_since": cutoff,
	}, startStr, endStr, nil
}

// Overview returns the dashboard overview summary.
func (s *Store) Overview() (map[string]any, error) {
	offset := s.tzOffset(s.DB)
	today := nowDate(offset)
	todayStr := today.Format("2006-01-02")
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, today.Location()).Format("2006-01-02")
	monthEnd := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, today.Location()).AddDate(0, 1, 0).Format("2006-01-02")

	sum := func(q string, args ...any) map[string]int64 {
		var up, down int64
		_ = s.DB.QueryRow(q, args...).Scan(&up, &down)
		return map[string]int64{"up": up, "down": down, "total": up + down}
	}
	lifetime := sum("SELECT COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_total")
	daily := sum("SELECT COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_daily WHERE date=?", todayStr)
	monthly := sum("SELECT COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_daily WHERE date>=? AND date<?", monthStart, monthEnd)

	cutoff := time.Now().Unix() - OnlineSeconds
	var activeNodes, onlineNodes, pendingNodes, unsyncedNodes, errorNodes int
	var lastReport int64
	rows, err := s.DB.Query("SELECT status,last_seen,revision,applied_revision,last_error FROM nodes")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st, lErr string
		var seen, rev, appRev int64
		if rows.Scan(&st, &seen, &rev, &appRev, &lErr) == nil {
			if seen > lastReport {
				lastReport = seen
			}
			switch st {
			case "unjoined":
				pendingNodes++
			case "active":
				activeNodes++
				if seen >= cutoff {
					onlineNodes++
				}
				if rev != appRev {
					unsyncedNodes++
				}
				if lErr != "" {
					errorNodes++
				}
			}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	quotas, err := s.quotaValues(s.DB, offset, "")
	if err != nil {
		return nil, err
	}
	var totalUsers, enabledUsers, quotaBlockedUsers int
	uRows, err := s.DB.Query("SELECT id,enabled FROM users")
	if err != nil {
		return nil, err
	}
	for uRows.Next() {
		var id string
		var en int
		if uRows.Scan(&id, &en) == nil {
			totalUsers++
			if en == 0 {
				continue
			}
			if quotas[id].QuotaBlocked {
				quotaBlockedUsers++
			} else {
				enabledUsers++
			}
		}
	}
	if err := uRows.Close(); err != nil {
		return nil, err
	}

	return map[string]any{
		"version":               s.Version,
		"server_time":           time.Now().Unix(),
		"timezone_offset":       offset,
		"users":                 totalUsers,
		"enabled_users":         enabledUsers,
		"quota_blocked_users":   quotaBlockedUsers,
		"nodes":                 activeNodes,
		"online_nodes":          onlineNodes,
		"pending_nodes":         pendingNodes,
		"unsynced_nodes":        unsyncedNodes,
		"error_nodes":           errorNodes,
		"lifetime":              lifetime,
		"today":                 daily,
		"month":                 monthly,
		"last_report_at":        lastReport,
		"detail_retention_days": TrafficRetentionDays,
	}, nil
}

// ListUsers returns all users with lifetime/today/month/period traffic and quotas.
func (s *Store) ListUsers(selectedMonth string) (map[string]any, error) {
	offset := s.tzOffset(s.DB)
	today := nowDate(offset)
	todayStr := today.Format("2006-01-02")
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, today.Location()).Format("2006-01-02")
	monthEnd := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, today.Location()).AddDate(0, 1, 0).Format("2006-01-02")
	period, pStart, pEnd, err := s.monthPeriod(today, selectedMonth)
	if err != nil {
		return nil, err
	}
	type pair struct{ up, down int64 }
	totals := map[string]pair{}
	tRows, err := s.DB.Query("SELECT user_id,COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_total GROUP BY user_id")
	if err != nil {
		return nil, err
	}
	for tRows.Next() {
		var uid string
		var p pair
		if tRows.Scan(&uid, &p.up, &p.down) == nil {
			totals[uid] = p
		}
	}
	if err := tRows.Close(); err != nil {
		return nil, err
	}
	todayMap, monthMap := map[string]int64{}, map[string]int64{}
	periodMap := map[string]pair{}
	pRows, err := s.DB.Query(
		`SELECT user_id,
		 COALESCE(SUM(CASE WHEN date=? THEN up+down ELSE 0 END),0),
		 COALESCE(SUM(CASE WHEN date>=? AND date<? THEN up+down ELSE 0 END),0),
		 COALESCE(SUM(CASE WHEN date>=? AND date<? THEN up ELSE 0 END),0),
		 COALESCE(SUM(CASE WHEN date>=? AND date<? THEN down ELSE 0 END),0)
		 FROM traffic_daily GROUP BY user_id`,
		todayStr, monthStart, monthEnd, pStart, pEnd, pStart, pEnd,
	)
	if err != nil {
		return nil, err
	}
	for pRows.Next() {
		var uid string
		var td, mo, pu, pd int64
		if pRows.Scan(&uid, &td, &mo, &pu, &pd) == nil {
			todayMap[uid] = td
			monthMap[uid] = mo
			periodMap[uid] = pair{pu, pd}
		}
	}
	if err := pRows.Close(); err != nil {
		return nil, err
	}
	cutoff := time.Now().Unix() - OnlineSeconds
	assigns := map[string][]map[string]any{}
	aRows, err := s.DB.Query("SELECT a.user_id,n.id,n.name,n.status,n.revision,n.applied_revision,n.last_seen FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE n.status='active'")
	if err != nil {
		return nil, err
	}
	for aRows.Next() {
		var uid, nid, nname, st string
		var rev, appRev, seen int64
		if aRows.Scan(&uid, &nid, &nname, &st, &rev, &appRev, &seen) == nil {
			assigns[uid] = append(assigns[uid], map[string]any{
				"id": nid, "name": nname, "status": st,
				"revision": rev, "applied_revision": appRev,
				"last_seen": seen, "online": seen >= cutoff,
			})
		}
	}
	if err := aRows.Close(); err != nil {
		return nil, err
	}
	quotas, err := s.quotaValues(s.DB, offset, "")
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query("SELECT id,name,enabled,created_at,updated_at FROM users ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []map[string]any{}
	for rows.Next() {
		var id, name string
		var en int
		var cAt, uAt int64
		if rows.Scan(&id, &name, &en, &cAt, &uAt) != nil {
			continue
		}
		t := totals[id]
		pv := periodMap[id]
		qi := quotas[id]
		ns := assigns[id]
		if ns == nil {
			ns = []map[string]any{}
		}
		users = append(users, map[string]any{
			"id": id, "name": name, "enabled": en != 0,
			"created_at": cAt, "updated_at": uAt,
			"up": t.up, "down": t.down, "total": t.up + t.down,
			"today": todayMap[id], "month": monthMap[id],
			"period_up": pv.up, "period_down": pv.down, "period_total": pv.up + pv.down,
			"nodes": ns, "quota_bytes": qi.QuotaBytes, "quota_period": qi.QuotaPeriod,
			"quota_up": qi.QuotaUp, "quota_down": qi.QuotaDown, "quota_used": qi.QuotaUsed,
			"quota_blocked": qi.QuotaBlocked, "quota_remaining": qi.QuotaRemaining, "quota_reset": qi.QuotaReset,
		})
	}
	return map[string]any{"users": users, "timezone_offset": offset, "period": period, "detail_retention_days": TrafficRetentionDays}, nil
}

// UserDetail fetches a single user's credentials and active node assignments.
func (s *Store) UserDetail(uid string) (map[string]any, error) {
	if !schema.UserIDRe.MatchString(uid) {
		return nil, apiErr(400, "用户 ID 不合法")
	}
	var name, uUUID, tuic, ss, snell, qp, subTok, subName string
	var en, subEn int
	var qb, subExp, cAt, uAt int64
	err := s.DB.QueryRow(
		"SELECT name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at FROM users WHERE id=?",
		uid,
	).Scan(&name, &uUUID, &tuic, &ss, &snell, &en, &qb, &qp, &subTok, &subName, &subEn, &subExp, &cAt, &uAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apiErr(404, "用户不存在")
	}
	if err != nil {
		return nil, err
	}
	nodeIDs := []string{}
	rows, err := s.DB.Query("SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND n.status='active'", uid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil {
			nodeIDs = append(nodeIDs, nid)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return map[string]any{
		"id": uid, "name": name, "uuid": uUUID, "tuic_pass": tuic, "ss2022_pass": ss, "snell_userkey": snell,
		"enabled": en != 0, "quota_bytes": qb, "quota_period": qp,
		"subscription_token": subTok, "subscription_name": subName, "subscription_enabled": subEn != 0,
		"subscription_expires_at": subExp, "created_at": cAt, "updated_at": uAt, "node_ids": nodeIDs,
	}, nil
}

// ListNodes returns all nodes with status, online flag, inbounds, and traffic totals.
func (s *Store) ListNodes() (map[string]any, error) {
	cutoff := time.Now().Unix() - OnlineSeconds
	assignedUsers := map[string][]string{}
	aRows, err := s.DB.Query("SELECT node_id,user_id FROM assignments ORDER BY user_id")
	if err != nil {
		return nil, err
	}
	for aRows.Next() {
		var nid, uid string
		if aRows.Scan(&nid, &uid) == nil {
			assignedUsers[nid] = append(assignedUsers[nid], uid)
		}
	}
	if err := aRows.Close(); err != nil {
		return nil, err
	}
	type pair struct{ up, down int64 }
	totals := map[string]pair{}
	tRows, err := s.DB.Query("SELECT node_id,COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_total GROUP BY node_id")
	if err != nil {
		return nil, err
	}
	for tRows.Next() {
		var nid string
		var p pair
		if tRows.Scan(&nid, &p.up, &p.down) == nil {
			totals[nid] = p
		}
	}
	if err := tRows.Close(); err != nil {
		return nil, err
	}
	rows, err := s.DB.Query("SELECT id,name,status,token_hash,hostname,agent_version,inbounds,revision,applied_revision,last_seen,service_running,last_error,created_at,join_expires FROM nodes ORDER BY created_at DESC,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := []map[string]any{}
	for rows.Next() {
		var id, name, status, host, ver, ibRaw, lErr string
		var tokHash sql.NullString
		var rev, appRev, seen, cAt, jExp int64
		var running int
		if rows.Scan(&id, &name, &status, &tokHash, &host, &ver, &ibRaw, &rev, &appRev, &seen, &running, &lErr, &cAt, &jExp) != nil {
			continue
		}
		var ibs []model.InboundInfo
		_ = json.Unmarshal([]byte(ibRaw), &ibs)
		if ibs == nil {
			ibs = []model.InboundInfo{}
		}
		uids := assignedUsers[id]
		if uids == nil {
			uids = []string{}
		}
		t := totals[id]
		nodes = append(nodes, map[string]any{
			"id": id, "name": name, "status": status, "hostname": host, "agent_version": ver,
			"registered": tokHash.Valid, "online": status == "active" && seen >= cutoff,
			"service_running": running != 0, "revision": rev, "applied_revision": appRev,
			"last_seen": seen, "last_error": lErr, "created_at": cAt, "join_expires": jExp,
			"inbounds": ibs, "users_count": len(uids), "user_ids": uids, "up": t.up, "down": t.down, "total": t.up + t.down,
		})
	}
	return map[string]any{"nodes": nodes, "server_time": time.Now().Unix()}, nil
}

// Traffic returns daily and per-node traffic breakdowns.
func (s *Store) Traffic(uid, nodeID string, days int, selectedMonth string) (map[string]any, error) {
	if uid != "" && !schema.UserIDRe.MatchString(uid) {
		return nil, apiErr(400, "用户 ID 不合法")
	}
	if nodeID != "" && !schema.NodeIDRe.MatchString(nodeID) {
		return nil, apiErr(400, "服务器 ID 不合法")
	}
	if days < 1 || days > MaxChartDays {
		days = 30
	}
	var clauses []string
	var params []any
	if uid != "" {
		clauses = append(clauses, "user_id=?")
		params = append(params, uid)
	}
	if nodeID != "" {
		clauses = append(clauses, "node_id=?")
		params = append(params, nodeID)
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	var lifeUp, lifeDown int64
	_ = s.DB.QueryRow("SELECT COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_total"+where, params...).Scan(&lifeUp, &lifeDown)

	offset := s.tzOffset(s.DB)
	today := nowDate(offset)
	var period map[string]any
	var startStr, endStr string
	var startDate time.Time
	numDays := days
	if selectedMonth != "" {
		var err error
		period, startStr, endStr, err = s.monthPeriod(today, selectedMonth)
		if err != nil {
			return nil, err
		}
		startDate, _ = time.Parse("2006-01-02", startStr)
		endDate, _ := time.Parse("2006-01-02", endStr)
		numDays = int(endDate.Sub(startDate).Hours()/24 + 0.5)
	} else {
		startDate = today.AddDate(0, 0, -(days - 1))
		startStr = startDate.Format("2006-01-02")
		endStr = today.AddDate(0, 0, 1).Format("2006-01-02")
	}
	rangeWhere := " WHERE date>=? AND date<?"
	rangeParams := append([]any{startStr, endStr}, params...)
	if len(clauses) > 0 {
		rangeWhere += " AND " + strings.Join(clauses, " AND ")
	}
	type pair struct{ up, down int64 }
	dayMap := map[string]pair{}
	dRows, err := s.DB.Query("SELECT date,COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic_daily"+rangeWhere+" GROUP BY date", rangeParams...)
	if err != nil {
		return nil, err
	}
	for dRows.Next() {
		var d string
		var p pair
		if dRows.Scan(&d, &p.up, &p.down) == nil {
			dayMap[d] = p
		}
	}
	if err := dRows.Close(); err != nil {
		return nil, err
	}
	daily := make([]map[string]any, 0, numDays)
	var pUp, pDown int64
	for i := 0; i < numDays; i++ {
		k := startDate.AddDate(0, 0, i).Format("2006-01-02")
		p := dayMap[k]
		pUp += p.up
		pDown += p.down
		daily = append(daily, map[string]any{"date": k, "up": p.up, "down": p.down, "total": p.up + p.down})
	}
	if period != nil {
		period["up"] = pUp
		period["down"] = pDown
		period["total"] = pUp + pDown
	}
	names := map[string]string{}
	nRows, err := s.DB.Query("SELECT id,name FROM nodes")
	if err != nil {
		return nil, err
	}
	for nRows.Next() {
		var id, n string
		if nRows.Scan(&id, &n) == nil {
			names[id] = n
		}
	}
	if err := nRows.Close(); err != nil {
		return nil, err
	}
	nodeQuery := "SELECT node_id,COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM "
	nodeParams := params
	if period != nil {
		nodeQuery += "traffic_daily" + rangeWhere
		nodeParams = rangeParams
	} else {
		nodeQuery += "traffic_total" + where
	}
	nodeQuery += " GROUP BY node_id"
	type nodeEntry struct {
		ID, Name        string
		Up, Down, Total int64
	}
	var list []nodeEntry
	bRows, err := s.DB.Query(nodeQuery, nodeParams...)
	if err != nil {
		return nil, err
	}
	for bRows.Next() {
		var nid string
		var up, down int64
		if bRows.Scan(&nid, &up, &down) == nil {
			nm := names[nid]
			if nm == "" {
				nm = nid
			}
			list = append(list, nodeEntry{nid, nm, up, down, up + down})
		}
	}
	if err := bRows.Close(); err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Total > list[j].Total })
	byNode := make([]map[string]any, 0, len(list))
	for _, x := range list {
		byNode = append(byNode, map[string]any{"id": x.ID, "name": x.Name, "up": x.Up, "down": x.Down, "total": x.Total})
	}
	return map[string]any{
		"lifetime":              map[string]int64{"up": lifeUp, "down": lifeDown, "total": lifeUp + lifeDown},
		"daily":                 daily,
		"by_node":               byNode,
		"timezone_offset":       offset,
		"detail_retention_days": TrafficRetentionDays,
		"period":                period,
	}, nil
}

// Activity returns daily domain hit trend and top domains / source IPs.
func (s *Store) Activity(uid, nodeID, search string, days int) (map[string]any, error) {
	if uid != "" && !schema.UserIDRe.MatchString(uid) {
		return nil, apiErr(400, "用户 ID 不合法")
	}
	if nodeID != "" && !schema.NodeIDRe.MatchString(nodeID) {
		return nil, apiErr(400, "服务器 ID 不合法")
	}
	if days < 1 || days > 90 {
		days = 7
	}
	search = strings.TrimSpace(search)
	if len([]rune(search)) > 100 {
		return nil, apiErr(400, "搜索域名过长")
	}
	ret := s.activityRetention(s.DB)
	if days > ret {
		days = ret
	}
	offset := s.tzOffset(s.DB)
	today := nowDate(offset)
	since := today.AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	conds := []string{"date>=?"}
	params := []any{since}
	if uid != "" {
		conds = append(conds, "user_id=?")
		params = append(params, uid)
	}
	if nodeID != "" {
		conds = append(conds, "node_id=?")
		params = append(params, nodeID)
	}
	baseWhere := strings.Join(conds, " AND ")
	domWhere := baseWhere + " AND kind='domain'"
	domParams := append([]any{}, params...)
	if search != "" {
		domWhere += " AND instr(lower(value),lower(?))>0"
		domParams = append(domParams, search)
	}
	dailyMap := map[string]int64{}
	dRows, err := s.DB.Query("SELECT date,COALESCE(SUM(count),0) FROM activity_daily WHERE "+domWhere+" GROUP BY date", domParams...)
	if err != nil {
		return nil, err
	}
	for dRows.Next() {
		var d string
		var c int64
		if dRows.Scan(&d, &c) == nil {
			dailyMap[d] = c
		}
	}
	if err := dRows.Close(); err != nil {
		return nil, err
	}
	daily := make([]map[string]any, 0, days)
	var domainHits int64
	for i := 0; i < days; i++ {
		d := today.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		c := dailyMap[d]
		domainHits += c
		daily = append(daily, map[string]any{"date": d, "count": c})
	}
	var uniqueDomains, uniqueIPs int64
	var lastDate sql.NullString
	_ = s.DB.QueryRow("SELECT COUNT(DISTINCT value) FROM activity_daily WHERE "+domWhere, domParams...).Scan(&uniqueDomains)
	_ = s.DB.QueryRow("SELECT COUNT(DISTINCT value) FROM activity_daily WHERE "+baseWhere+" AND kind='source_ip'", params...).Scan(&uniqueIPs)
	_ = s.DB.QueryRow("SELECT MAX(date) FROM activity_daily WHERE "+baseWhere, params...).Scan(&lastDate)

	topList := func(where string, args []any) ([]map[string]any, error) {
		out := []map[string]any{}
		rows, err := s.DB.Query("SELECT value,COALESCE(SUM(count),0) c FROM activity_daily WHERE "+where+" GROUP BY value ORDER BY c DESC,value LIMIT 20", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var v string
			var c int64
			if rows.Scan(&v, &c) == nil {
				out = append(out, map[string]any{"name": v, "count": c})
			}
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		return out, nil
	}
	listNamed := func(table string) ([]map[string]any, error) {
		out := []map[string]any{}
		rows, err := s.DB.Query("SELECT id,name FROM " + table + " ORDER BY name COLLATE NOCASE")
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, n string
			if rows.Scan(&id, &n) == nil {
				out = append(out, map[string]any{"id": id, "name": n})
			}
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		return out, nil
	}
	domains, err := topList(domWhere, domParams)
	if err != nil {
		return nil, err
	}
	sources, err := topList(baseWhere+" AND kind='source_ip'", params)
	if err != nil {
		return nil, err
	}
	users, err := listNamed("users")
	if err != nil {
		return nil, err
	}
	nodes, err := listNamed("nodes")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"summary": map[string]any{
			"domain_hits":    domainHits,
			"unique_domains": uniqueDomains,
			"unique_ips":     uniqueIPs,
			"last_date":      lastDate.String,
		},
		"daily":           daily,
		"domains":         domains,
		"sources":         sources,
		"users":           users,
		"nodes":           nodes,
		"days":            days,
		"retention_days":  ret,
		"timezone_offset": offset,
	}, nil
}

// Logs returns the latest 200 audit log entries.
func (s *Store) Logs() (map[string]any, error) {
	rows, err := s.DB.Query("SELECT id,ts,actor,action,detail FROM audit ORDER BY id DESC LIMIT 200")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := []map[string]any{}
	for rows.Next() {
		var id, ts int64
		var actor, action, detail string
		if rows.Scan(&id, &ts, &actor, &action, &detail) == nil {
			logs = append(logs, map[string]any{"id": id, "ts": ts, "actor": actor, "action": action, "detail": detail})
		}
	}
	return map[string]any{"logs": logs}, nil
}

// Settings returns persisted center settings.
func (s *Store) Settings() (map[string]any, error) {
	out := map[string]any{"timezone_offset": 480, "activity_retention_days": DefaultActivityRetentionDay}
	rows, err := s.DB.Query("SELECT key,value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			if k == "timezone_offset" || k == "activity_retention_days" {
				if n, err := strconv.Atoi(v); err == nil {
					out[k] = n
					continue
				}
			}
			out[k] = v
		}
	}
	out["default_clash_template"] = DefaultClashTemplate
	out["default_node_name_template"] = DefaultNodeNameTemplate
	return out, nil
}

// SaveSettings updates timezone, retention days, or subscription templates.
func (s *Store) SaveSettings(data map[string]any, actor string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if raw, ok := data["timezone_offset"]; ok {
		off, ok := asInt64(raw)
		if !ok || off < -720 || off > 840 || off%15 != 0 {
			return apiErr(400, "时区偏移须为 -720..840 且是 15 的倍数")
		}
		_, _ = tx.Exec("INSERT OR REPLACE INTO settings(key,value) VALUES('timezone_offset',?)", strconv.FormatInt(off, 10))
		auditLog(tx, actor, "settings.timezone", fmt.Sprintf("UTC 偏移 %d 分钟", off))
	}
	if raw, ok := data["activity_retention_days"]; ok {
		d, ok := asInt64(raw)
		if !ok || d < 1 || d > 90 {
			return apiErr(400, "行为记录保留天数须为 1..90")
		}
		_, _ = tx.Exec("INSERT OR REPLACE INTO settings(key,value) VALUES('activity_retention_days',?)", strconv.FormatInt(d, 10))
		auditLog(tx, actor, "settings.activity", fmt.Sprintf("activity_retention_days=%d", d))
	}
	allowed := map[string]map[string]bool{
		"node_name_template": {"server": true, "inbound": true, "username": true, "index": true},
		"clash_template":     {"proxies": true, "proxy_names": true, "proxy_names_yaml": true, "subscription_name": true, "group_name": true, "proxy_groups": true, "rules": true},
	}
	for k, okFields := range allowed {
		raw, exists := data[k]
		if !exists {
			continue
		}
		val, ok := raw.(string)
		limit := 160
		if k == "clash_template" {
			limit = 64000
		}
		if !ok || strings.TrimSpace(val) == "" || len(val) > limit {
			return apiErr(400, "模板为空或过长")
		}
		if k == "node_name_template" && strings.ContainsAny(val, "\r\n\t") {
			return apiErr(400, "节点名称模板须为单行文本")
		}
		matches := anyPlaceholderRe.FindAllStringSubmatch(val, -1)
		proxyCount := 0
		for _, m := range matches {
			if !okFields[m[1]] {
				return apiErr(400, "模板包含未知占位符")
			}
			if m[1] == "proxies" {
				proxyCount++
			}
		}
		if k == "clash_template" {
			if proxyCount != 1 {
				return apiErr(400, "Clash 模板必须包含一个 {{proxies}} 占位符")
			}
			for _, line := range strings.Split(val, "\n") {
				trimmed := strings.TrimSuffix(line, "\r")
				if strings.TrimSpace(trimmed) == "{{proxies}}" && trimmed != "{{proxies}}" {
					return apiErr(400, "{{proxies}} 占位符必须顶格独占一行")
				}
				if strings.Contains(trimmed, "{{proxy_names_yaml}}") && strings.TrimSpace(trimmed) != "{{proxy_names_yaml}}" {
					return apiErr(400, "{{proxy_names_yaml}} 占位符必须独占一行（可带前导缩进）")
				}
			}
		}
		_, _ = tx.Exec("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", k, val)
		auditLog(tx, actor, "settings.subscription", "更新订阅模板")
	}
	return tx.Commit()
}
