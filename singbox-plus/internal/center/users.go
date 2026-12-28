package center

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

func genSS2022Pass() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

func genHex16() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func genUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type quotaInfo struct {
	QuotaBytes     int64  `json:"quota_bytes"`
	QuotaPeriod    string `json:"quota_period"`
	QuotaUp        int64  `json:"quota_up"`
	QuotaDown      int64  `json:"quota_down"`
	QuotaUsed      int64  `json:"quota_used"`
	QuotaBlocked   bool   `json:"quota_blocked"`
	QuotaRemaining *int64 `json:"quota_remaining"`
	QuotaReset     int64  `json:"quota_reset"`
}

func (s *Store) quotaValues(q querier, offset int, onlyUID string) (map[string]quotaInfo, error) {
	today := nowDate(offset)
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, today.Location())
	nextMonth := monthStart.AddDate(0, 1, 0)
	monthStartStr := monthStart.Format("2006-01-02")
	monthEndStr := nextMonth.Format("2006-01-02")
	resetTS := nextMonth.Unix()

	query := `SELECT u.id,u.quota_bytes,u.quota_period,
      CASE WHEN u.quota_period='total' THEN COALESCE(t.up,0) ELSE COALESCE(m.up,0) END,
      CASE WHEN u.quota_period='total' THEN COALESCE(t.down,0) ELSE COALESCE(m.down,0) END
      FROM users u
      LEFT JOIN (SELECT user_id,SUM(up) up,SUM(down) down FROM traffic_total GROUP BY user_id) t ON t.user_id=u.id
      LEFT JOIN (SELECT user_id,SUM(up) up,SUM(down) down FROM traffic_daily WHERE date>=? AND date<? GROUP BY user_id) m ON m.user_id=u.id`
	args := []any{monthStartStr, monthEndStr}
	if onlyUID != "" {
		query += " WHERE u.id=?"
		args = append(args, onlyUID)
	}
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := make(map[string]quotaInfo)
	for rows.Next() {
		var id string
		var qi quotaInfo
		if err := rows.Scan(&id, &qi.QuotaBytes, &qi.QuotaPeriod, &qi.QuotaUp, &qi.QuotaDown); err != nil {
			return nil, err
		}
		if qi.QuotaPeriod == "monthly" {
			qi.QuotaReset = resetTS
		}
		qi.QuotaUsed = qi.QuotaUp + qi.QuotaDown
		qi.QuotaBlocked = qi.QuotaBytes > 0 && qi.QuotaUsed >= qi.QuotaBytes
		if qi.QuotaBytes > 0 {
			rem := qi.QuotaBytes - qi.QuotaUsed
			if rem < 0 {
				rem = 0
			}
			qi.QuotaRemaining = &rem
		}
		res[id] = qi
	}
	return res, rows.Err()
}

func (s *Store) desiredUsers(q querier, nodeID string, offset int) ([]model.ManagedUser, string, error) {
	quotas, err := s.quotaValues(q, offset, "")
	if err != nil {
		return nil, "", err
	}
	rows, err := q.Query(
		`SELECT u.id,u.name,u.uuid,u.tuic_pass,u.ss2022_pass,u.snell_userkey
		 FROM users u JOIN assignments a ON a.user_id=u.id
		 WHERE a.node_id=? AND u.enabled=1 ORDER BY u.id`, nodeID,
	)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	users := []model.ManagedUser{}
	for rows.Next() {
		var u model.ManagedUser
		if err := rows.Scan(&u.ID, &u.Name, &u.UUID, &u.TUICPass, &u.SS2022Pass, &u.SnellUserKey); err != nil {
			return nil, "", err
		}
		if quotas[u.ID].QuotaBlocked {
			continue
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	b, _ := json.Marshal(users)
	return users, sha256Hex(string(b)), nil
}

func assignedNodes(tx *sql.Tx, uid string) (map[string]bool, error) {
	ids := map[string]bool{}
	if uid == "" {
		return ids, nil
	}
	rows, err := tx.Query("SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND n.status='active'", uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// Recompute only affected nodes in the same transaction as the user edit.
// Sync still handles time-based changes such as monthly quota resets.
func (s *Store) refreshRevisions(tx *sql.Tx, ids map[string]bool) (bool, error) {
	offset := s.tzOffset(tx)
	pending := false
	for id := range ids {
		_, hash, err := s.desiredUsers(tx, id, offset)
		if err != nil {
			return false, err
		}
		result, err := tx.Exec("UPDATE nodes SET desired_hash=?,revision=revision+1 WHERE id=? AND desired_hash<>?", hash, id, hash)
		if err != nil {
			return false, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		pending = pending || n > 0
	}
	return pending, nil
}

// SaveUser creates or updates a user and enforces global credential uniqueness across schema.Protocols.
func (s *Store) SaveUser(data map[string]any, actor, uid string) (map[string]any, error) {
	if uid != "" && !schema.UserIDRe.MatchString(uid) {
		return nil, apiErr(400, "用户 ID 不合法")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	type existingUser struct {
		name, uuid, tuic, ss, snell, quotaPeriod string
		enabled                                  bool
		quotaBytes                               int64
	}
	var old *existingUser
	if uid != "" {
		var e existingUser
		var en int
		if err := tx.QueryRow("SELECT name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period FROM users WHERE id=?", uid).
			Scan(&e.name, &e.uuid, &e.tuic, &e.ss, &e.snell, &en, &e.quotaBytes, &e.quotaPeriod); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, apiErr(404, "用户不存在")
			}
			return nil, err
		}
		e.enabled = en != 0
		old = &e
	}

	strField := func(k, fallback string) string {
		if v, ok := data[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return fallback
	}
	name := strField("name", "")
	if name == "" && old != nil {
		name = old.name
	}
	if !schema.NameRe.MatchString(name) {
		return nil, apiErr(400, "用户名仅允许 1–32 位英文字母或数字")
	}
	reset, _ := data["reset_credentials"].(bool)
	creds := map[string]string{}
	if reset {
		creds["uuid"] = genUUID()
		creds["tuic_pass"] = randomToken()[:24]
		creds["ss2022_pass"] = genSS2022Pass()
		creds["snell_userkey"] = genHex16()
	} else if old != nil {
		creds["uuid"] = strings.ToLower(strField("uuid", old.uuid))
		creds["tuic_pass"] = strField("tuic_pass", old.tuic)
		creds["ss2022_pass"] = strField("ss2022_pass", old.ss)
		creds["snell_userkey"] = strField("snell_userkey", old.snell)
	} else {
		creds["uuid"] = strings.ToLower(strField("uuid", genUUID()))
		creds["tuic_pass"] = strField("tuic_pass", randomToken()[:24])
		creds["ss2022_pass"] = strField("ss2022_pass", genSS2022Pass())
		creds["snell_userkey"] = strField("snell_userkey", genHex16())
	}
	for proto, spec := range schema.Protocols {
		val := creds[spec.CredField]
		if !schema.ValidateUserCred(proto, val) {
			return nil, apiErr(400, fmt.Sprintf("%s 格式不正确", spec.CredField))
		}
		if spec.CredField != "tuic_pass" {
			var hit string
			q := fmt.Sprintf("SELECT name FROM users WHERE %s=? AND id!=? LIMIT 1", spec.CredField)
			if tx.QueryRow(q, val, uid).Scan(&hit) == nil {
				return nil, apiErr(409, fmt.Sprintf("用户 %s 已使用相同 %s", hit, spec.CredField))
			}
		}
	}
	var dup int
	if tx.QueryRow("SELECT 1 FROM users WHERE name=? AND id!=?", name, uid).Scan(&dup) == nil {
		return nil, apiErr(409, "用户名已存在")
	}

	enabled := true
	if old != nil {
		enabled = old.enabled
	}
	if b, ok := data["enabled"].(bool); ok {
		enabled = b
	}
	var quota int64
	if old != nil {
		quota = old.quotaBytes
	}
	if rawQ, exists := data["quota_bytes"]; exists && rawQ != nil {
		qVal, ok := asInt64(rawQ)
		if !ok || qVal < 0 {
			return nil, apiErr(400, "流量额度不合法")
		}
		quota = qVal
	}
	period := strField("quota_period", "monthly")
	if old != nil {
		if _, has := data["quota_period"]; !has {
			period = old.quotaPeriod
		}
	}
	if period != "monthly" && period != "total" {
		return nil, apiErr(400, "额度周期必须为 monthly 或 total")
	}

	before, err := assignedNodes(tx, uid)
	if err != nil {
		return nil, err
	}
	nodeIDs := make([]string, 0, len(before))
	if rawIDs, has := data["node_ids"]; has {
		arr, ok := rawIDs.([]any)
		if !ok {
			return nil, apiErr(400, "授权服务器列表格式不正确")
		}
		seen := map[string]bool{}
		for _, item := range arr {
			sID, ok := item.(string)
			if !ok || seen[sID] || !schema.NodeIDRe.MatchString(sID) {
				return nil, apiErr(400, "授权服务器列表格式不正确")
			}
			var st string
			if err := tx.QueryRow("SELECT status FROM nodes WHERE id=?", sID).Scan(&st); err != nil || st != "active" {
				return nil, apiErr(409, "服务器尚未接入或已解绑，请刷新授权列表")
			}
			seen[sID] = true
			nodeIDs = append(nodeIDs, sID)
		}
	} else {
		for nid := range before {
			nodeIDs = append(nodeIDs, nid)
		}
	}

	changed := old == nil || old.name != name || old.uuid != creds["uuid"] || old.tuic != creds["tuic_pass"] ||
		old.ss != creds["ss2022_pass"] || old.snell != creds["snell_userkey"] || old.enabled != enabled ||
		old.quotaBytes != quota || old.quotaPeriod != period || len(before) != len(nodeIDs)
	if !changed {
		for _, nid := range nodeIDs {
			if !before[nid] {
				changed = true
				break
			}
		}
	}

	nowSec := time.Now().Unix()
	enInt := 0
	if enabled {
		enInt = 1
	}
	if old != nil {
		_, err = tx.Exec(
			"UPDATE users SET name=?,uuid=?,tuic_pass=?,ss2022_pass=?,snell_userkey=?,enabled=?,quota_bytes=?,quota_period=?,updated_at=? WHERE id=?",
			name, creds["uuid"], creds["tuic_pass"], creds["ss2022_pass"], creds["snell_userkey"], enInt, quota, period, nowSec, uid,
		)
	} else {
		uid = randomID("u_")
		_, err = tx.Exec(
			`INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,
			 subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?,'plzquick',1,0,?,?)`,
			uid, name, creds["uuid"], creds["tuic_pass"], creds["ss2022_pass"], creds["snell_userkey"], enInt, quota, period, randomToken(), nowSec, nowSec,
		)
	}
	if err != nil {
		return nil, err
	}
	pending := false
	if changed {
		if _, err = tx.Exec("DELETE FROM assignments WHERE user_id=? AND node_id IN (SELECT id FROM nodes WHERE status='active')", uid); err != nil {
			return nil, err
		}
		for _, nid := range nodeIDs {
			if _, err = tx.Exec("INSERT INTO assignments(user_id,node_id) VALUES(?,?)", uid, nid); err != nil {
				return nil, err
			}
			before[nid] = true
		}
		pending, err = s.refreshRevisions(tx, before)
		if err != nil {
			return nil, err
		}
		act := "user.create"
		if old != nil {
			act = "user.update"
		}
		stateText := "禁用"
		if enabled {
			stateText = "启用"
		}
		auditLog(tx, actor, act, fmt.Sprintf("%s：%s，授权 %d 台服务器", name, stateText, len(nodeIDs)))
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{"id": uid, "ok": true, "changed": changed, "requires_sync": pending}, nil
}

// DeleteUser removes a user (FK ON DELETE CASCADE clears assignments, traffic and activity).
func (s *Store) DeleteUser(uid, actor string) error {
	if !schema.UserIDRe.MatchString(uid) {
		return apiErr(400, "用户 ID 不合法")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	if err := tx.QueryRow("SELECT name FROM users WHERE id=?", uid).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return apiErr(404, "用户不存在")
		}
		return err
	}
	ids, err := assignedNodes(tx, uid)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM users WHERE id=?", uid); err != nil {
		return err
	}
	if _, err = s.refreshRevisions(tx, ids); err != nil {
		return err
	}
	auditLog(tx, actor, "user.delete", name+"：永久删除用户、授权、流量和订阅")
	return tx.Commit()
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case float64:
		return int64(x), float64(int64(x)) == x
	case int64:
		return x, true
	case int:
		return int64(x), true
	default:
		return 0, false
	}
}
