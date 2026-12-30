package center

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/showcode1024/easysingbox/singbox-plus/internal/model"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/paths"
	"github.com/showcode1024/easysingbox/singbox-plus/internal/schema"
)

// CreateNode adds a new unjoined node and returns a one-time join code.
func (s *Store) CreateNode(name, actor string) (map[string]any, error) {
	cleanName, err := cleanText(name, "服务器名称", 1, 80)
	if err != nil {
		return nil, err
	}
	id := randomID("n_")
	code := randomToken()
	nowSec := time.Now().Unix()
	exp := nowSec + 600
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(
		"INSERT INTO nodes(id,name,status,join_hash,join_expires,created_at) VALUES(?,?,?,?,?,?)",
		id, cleanName, "unjoined", sha256Hex(code), exp, nowSec,
	); err != nil {
		return nil, err
	}
	auditLog(tx, actor, "node.create", cleanName)
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{"node_id": id, "join_code": code, "expires_at": exp, "name": cleanName}, nil
}

// RenameNode updates the display name of an existing node.
func (s *Store) RenameNode(id, name, actor string) (map[string]any, error) {
	if !schema.NodeIDRe.MatchString(id) {
		return nil, apiErr(400, "服务器 ID 不合法")
	}
	cleanName, err := cleanText(name, "服务器名称", 1, 80)
	if err != nil {
		return nil, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var old string
	if err := tx.QueryRow("SELECT name FROM nodes WHERE id=?", id).Scan(&old); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apiErr(404, "服务器不存在")
		}
		return nil, err
	}
	changed := old != cleanName
	if changed {
		_, _ = tx.Exec("UPDATE nodes SET name=? WHERE id=?", cleanName, id)
		auditLog(tx, actor, "node.rename", old+" → "+cleanName)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{"node_id": id, "name": cleanName, "changed": changed}, nil
}

// ReissueJoin issues a fresh one-time join code for unjoined, detached, or active nodes.
func (s *Store) ReissueJoin(id, actor string) (map[string]any, error) {
	if !schema.NodeIDRe.MatchString(id) {
		return nil, apiErr(400, "服务器 ID 不合法")
	}
	code := randomToken()
	exp := time.Now().Unix() + 600
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var name, status string
	if err := tx.QueryRow("SELECT name,status FROM nodes WHERE id=?", id).Scan(&name, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apiErr(404, "服务器不存在")
		}
		return nil, err
	}
	if status == "deleted" {
		return nil, apiErr(409, "请先恢复归档服务器再生成接入码")
	}
	_, _ = tx.Exec("UPDATE nodes SET join_hash=?,join_expires=? WHERE id=?", sha256Hex(code), exp, id)
	auditLog(tx, actor, "node.join-code", name)
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{"node_id": id, "join_code": code, "expires_at": exp, "name": name}, nil
}

// RevokeNode detaches a node, clearing its token hash while preserving history.
func (s *Store) RevokeNode(id, actor string) error { return s.setNodeRetired(id, actor, "detached") }

// DeleteNode archives a node as deleted, preserving history.
func (s *Store) DeleteNode(id, actor string) error { return s.setNodeRetired(id, actor, "deleted") }

func (s *Store) setNodeRetired(id, actor, status string) error {
	if !schema.NodeIDRe.MatchString(id) {
		return apiErr(400, "服务器 ID 不合法")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	if err := tx.QueryRow("SELECT name FROM nodes WHERE id=?", id).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return apiErr(404, "服务器不存在")
		}
		return err
	}
	_, _ = tx.Exec("UPDATE nodes SET status=?,token_hash=NULL,join_hash=NULL,join_expires=0,applied_revision=0,last_error='',service_running=0 WHERE id=?", status, id)
	auditLog(tx, actor, "node."+status, name+"：保留历史流量")
	return tx.Commit()
}

// RestoreNode restores a deleted node back to detached status.
func (s *Store) RestoreNode(id, actor string) error {
	if !schema.NodeIDRe.MatchString(id) {
		return apiErr(400, "服务器 ID 不合法")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var name, status string
	if err := tx.QueryRow("SELECT name,status FROM nodes WHERE id=?", id).Scan(&name, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return apiErr(404, "服务器不存在")
		}
		return err
	}
	if status != "deleted" {
		return apiErr(409, "服务器未归档，无法恢复")
	}
	_, _ = tx.Exec("UPDATE nodes SET status='detached' WHERE id=?", id)
	auditLog(tx, actor, "node.restore", name+"：恢复为已解绑")
	return tx.Commit()
}

// SetNodeUsers replaces the set of users authorized on an active node.
func (s *Store) SetNodeUsers(id string, rawUserIDs []any, actor string) (map[string]any, error) {
	if !schema.NodeIDRe.MatchString(id) {
		return nil, apiErr(400, "服务器 ID 不合法")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var name, status string
	if err := tx.QueryRow("SELECT name,status FROM nodes WHERE id=?", id).Scan(&name, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apiErr(404, "服务器不存在")
		}
		return nil, err
	}
	if status != "active" {
		return nil, apiErr(409, "服务器尚未接入或已解绑，无法调整授权用户")
	}

	seen := map[string]bool{}
	userIDs := make([]string, 0, len(rawUserIDs))
	for _, item := range rawUserIDs {
		uid, ok := item.(string)
		if !ok || seen[uid] || !schema.UserIDRe.MatchString(uid) {
			return nil, apiErr(400, "授权用户列表格式不正确")
		}
		var exists int
		if err := tx.QueryRow("SELECT 1 FROM users WHERE id=?", uid).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, apiErr(409, "部分用户不存在，请刷新授权列表")
			}
			return nil, err
		}
		seen[uid] = true
		userIDs = append(userIDs, uid)
	}

	before := map[string]bool{}
	rows, err := tx.Query("SELECT user_id FROM assignments WHERE node_id=?", id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			_ = rows.Close()
			return nil, err
		}
		before[uid] = true
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	changed := len(before) != len(userIDs)
	if !changed {
		for _, uid := range userIDs {
			if !before[uid] {
				changed = true
				break
			}
		}
	}

	pending := false
	if changed {
		if _, err := tx.Exec("DELETE FROM assignments WHERE node_id=?", id); err != nil {
			return nil, err
		}
		for _, uid := range userIDs {
			if _, err := tx.Exec("INSERT INTO assignments(user_id,node_id) VALUES(?,?)", uid, id); err != nil {
				return nil, err
			}
		}
		pending, err = s.refreshRevisions(tx, map[string]bool{id: true})
		if err != nil {
			return nil, err
		}
		auditLog(tx, actor, "node.users", fmt.Sprintf("%s：授权 %d 位用户", name, len(userIDs)))
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{
		"node_id":       id,
		"ok":            true,
		"changed":       changed,
		"requires_sync": pending,
		"users_count":   len(userIDs),
	}, nil
}

func cleanInbounds(raw []model.InboundInfo) ([]model.InboundInfo, error) {
	if len(raw) > 2000 {
		return nil, apiErr(400, "入口清单过大")
	}
	out := make([]model.InboundInfo, 0, len(raw))
	for _, ib := range raw {
		proto := schema.Protocol(ib.Type)
		if _, ok := schema.Protocols[proto]; !ok {
			continue
		}
		if ib.Port < 1 || ib.Port > 65535 || ib.Name == "" || ib.Tag == "" {
			return nil, apiErr(400, "入口名、标签或端口无效")
		}
		if strings.ContainsAny(ib.Server, " \t\r\n/?#@\\") || strings.ContainsAny(ib.SNI, " \t\r\n/?#@\\") {
			return nil, apiErr(400, "入口地址或 SNI 含非法字符")
		}
		if proto == "tuic" && ib.TUICPass != "" && !schema.ValidateUserCred("tuic", ib.TUICPass) {
			return nil, apiErr(400, "TUIC 密码无效")
		}
		if proto == "ss2022" && ib.Method != "" && ib.Method != paths.SS2022Method {
			return nil, apiErr(400, "不支持的 SS-2022 加密方式")
		}
		if proto == "snell" && ib.Mode != "" && ib.Mode != paths.SnellMode {
			return nil, apiErr(400, "不支持的 Snell 模式")
		}
		out = append(out, ib)
	}
	return out, nil
}

// Join handles POST /api/agent/join (protocol v2).
func (s *Store) Join(req model.JoinRequest) (model.JoinResponse, error) {
	if req.Protocol != model.ProtocolVersion {
		return model.JoinResponse{}, apiErr(400, "协议版本不兼容，请更新中控与 Agent")
	}
	code, err := cleanText(req.JoinCode, "接入码", 16, 256)
	if err != nil {
		return model.JoinResponse{}, err
	}
	hostname := req.Hostname
	if hostname == "" {
		hostname = "unknown"
	}
	if hostname, err = cleanText(hostname, "主机名", 1, 255); err != nil {
		return model.JoinResponse{}, err
	}
	ver := req.AgentVersion
	if ver == "" {
		ver = "unknown"
	}
	inbounds, err := cleanInbounds(req.Inbounds)
	if err != nil {
		return model.JoinResponse{}, err
	}

	token := randomToken()
	nowSec := time.Now().Unix()
	skipped := []string{}
	imported := 0

	tx, err := s.DB.Begin()
	if err != nil {
		return model.JoinResponse{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID, nodeName, status string
	var joinExp int64
	var rev int64
	err = tx.QueryRow("SELECT id,name,status,join_expires,revision FROM nodes WHERE join_hash=?", sha256Hex(code)).Scan(&nodeID, &nodeName, &status, &joinExp, &rev)
	if errors.Is(err, sql.ErrNoRows) || err != nil || joinExp <= nowSec || (status != "unjoined" && status != "detached" && status != "active") {
		return model.JoinResponse{}, apiErr(403, "接入码不存在、已过期或已使用", "join_invalid")
	}

	if req.ImportLocalUsers {
		for _, u := range req.Users {
			if !schema.NameRe.MatchString(u.Name) ||
				!schema.ValidateUserCred("vless", u.UUID) ||
				!schema.ValidateUserCred("tuic", u.TUICPass) ||
				!schema.ValidateUserCred("ss2022", u.SS2022Pass) ||
				!schema.ValidateUserCred("snell", u.SnellUserKey) {
				skipped = append(skipped, fmt.Sprintf("%s（凭据格式无效，已跳过）", u.Name))
				continue
			}
			uUUID := strings.ToLower(u.UUID)
			var existingID, existingUUID string
			qErr := tx.QueryRow("SELECT id,uuid FROM users WHERE name=?", u.Name).Scan(&existingID, &existingUUID)
			if qErr == nil {
				if strings.ToLower(existingUUID) == uUUID {
					_, _ = tx.Exec("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", existingID, nodeID)
					imported++
				} else {
					skipped = append(skipped, fmt.Sprintf("%s（用户名或凭据与中控冲突，已跳过）", u.Name))
				}
				continue
			}
			var conflict int
			if tx.QueryRow("SELECT 1 FROM users WHERE uuid=? OR ss2022_pass=? OR snell_userkey=? LIMIT 1", uUUID, u.SS2022Pass, u.SnellUserKey).Scan(&conflict) == nil {
				skipped = append(skipped, fmt.Sprintf("%s（用户名或凭据与中控冲突，已跳过）", u.Name))
				continue
			}
			uid := randomID("u_")
			if _, err := tx.Exec(
				`INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,
				 subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at)
				 VALUES(?,?,?,?,?,?,1,0,'monthly',?,'plzquick',1,0,?,?)`,
				uid, u.Name, uUUID, u.TUICPass, u.SS2022Pass, u.SnellUserKey, randomToken(), nowSec, nowSec,
			); err != nil {
				return model.JoinResponse{}, err
			}
			_, _ = tx.Exec("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", uid, nodeID)
			imported++
		}
	}

	if rev < 1 {
		rev = 1
	}
	ibBytes, _ := json.Marshal(inbounds)
	if _, err := tx.Exec(
		`UPDATE nodes SET status='active',token_hash=?,join_hash=NULL,join_expires=0,
		 hostname=?,agent_version=?,inbounds=?,revision=?,applied_revision=0,
		 desired_hash='',last_seen=?,last_error='' WHERE id=?`,
		sha256Hex(token), hostname, ver, string(ibBytes), rev, nowSec, nodeID,
	); err != nil {
		return model.JoinResponse{}, err
	}
	offset := s.tzOffset(tx)
	auditLog(tx, nodeID, "node.join", fmt.Sprintf("%s：已接入，导入 %d 位用户，跳过 %d 位", nodeName, imported, len(skipped)))
	if err := tx.Commit(); err != nil {
		return model.JoinResponse{}, err
	}
	return model.JoinResponse{
		Protocol:      model.ProtocolVersion,
		NodeID:        nodeID,
		NodeName:      nodeName,
		NodeToken:     token,
		TZOffset:      offset,
		ImportedCount: imported,
		Skipped:       skipped,
	}, nil
}

func (s *Store) authNode(q querier, id, token string) (name string, rev int64, desiredHash, lastReportID string, err error) {
	if !schema.NodeIDRe.MatchString(id) || !tokenRe.MatchString(token) {
		return "", 0, "", "", apiErr(401, "节点认证失败", "auth_invalid")
	}
	var status string
	var tokenHash sql.NullString
	err = q.QueryRow("SELECT name,status,token_hash,revision,desired_hash,last_report_id FROM nodes WHERE id=?", id).
		Scan(&name, &status, &tokenHash, &rev, &desiredHash, &lastReportID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", 0, "", "", err
	}
	if err != nil || status != "active" || !tokenHash.Valid ||
		subtle.ConstantTimeCompare([]byte(tokenHash.String), []byte(sha256Hex(token))) != 1 {
		return "", 0, "", "", apiErr(401, "节点凭据已失效", "auth_invalid")
	}
	return name, rev, desiredHash, lastReportID, nil
}

// Sync handles POST /api/agent/sync (protocol v2).
func (s *Store) Sync(req model.SyncRequest, token string) (model.SyncResponse, error) {
	if req.Protocol != model.ProtocolVersion {
		return model.SyncResponse{}, apiErr(400, "协议版本不兼容，请更新中控与 Agent")
	}
	if req.AppliedRevision < 0 || len(req.ReportID) > 128 || len(req.TrafficDelta) > 5000 || len(req.DomainCounts) > 10000 || len(req.SourceCounts) > 5000 {
		return model.SyncResponse{}, apiErr(400, "同步参数超出限制")
	}
	ver := req.AgentVersion
	if ver == "" {
		ver = "unknown"
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return model.SyncResponse{}, err
	}
	defer func() { _ = tx.Rollback() }()

	nodeName, rev, oldHash, lastReportID, err := s.authNode(tx, req.NodeID, token)
	if err != nil {
		return model.SyncResponse{}, err
	}
	if req.Inbounds != nil {
		ib, err := cleanInbounds(req.Inbounds)
		if err != nil {
			return model.SyncResponse{}, err
		}
		ibBytes, _ := json.Marshal(ib)
		if _, err := tx.Exec("UPDATE nodes SET inbounds=? WHERE id=?", string(ibBytes), req.NodeID); err != nil {
			return model.SyncResponse{}, err
		}
	}
	if req.ReportID != "" && req.ReportID != lastReportID {
		assigned := map[string]bool{}
		rows, err := tx.Query("SELECT user_id FROM assignments WHERE node_id=?", req.NodeID)
		if err != nil {
			return model.SyncResponse{}, err
		}
		for rows.Next() {
			var uid string
			if rows.Scan(&uid) == nil {
				assigned[uid] = true
			}
		}
		_ = rows.Close()

		for _, td := range req.TrafficDelta {
			if !assigned[td.UserID] {
				continue
			}
			if !dateRe.MatchString(td.Date) || td.Up < 0 || td.Down < 0 {
				return model.SyncResponse{}, apiErr(400, "流量增量格式错误")
			}
			if td.Up > 0 || td.Down > 0 {
				if _, err := tx.Exec(
					`INSERT INTO traffic_daily(date,node_id,user_id,up,down) VALUES(?,?,?,?,?)
					 ON CONFLICT(date,node_id,user_id) DO UPDATE SET
					 up=traffic_daily.up+excluded.up,down=traffic_daily.down+excluded.down`,
					td.Date, req.NodeID, td.UserID, td.Up, td.Down,
				); err != nil {
					return model.SyncResponse{}, err
				}
				if _, err := tx.Exec(
					`INSERT INTO traffic_total(node_id,user_id,up,down) VALUES(?,?,?,?)
					 ON CONFLICT(node_id,user_id) DO UPDATE SET
					 up=traffic_total.up+excluded.up,down=traffic_total.down+excluded.down`,
					req.NodeID, td.UserID, td.Up, td.Down,
				); err != nil {
					return model.SyncResponse{}, err
				}
			}
		}
		for _, pair := range []struct {
			kind  string
			items []model.ActivityItem
		}{
			{"domain", req.DomainCounts},
			{"source_ip", req.SourceCounts},
		} {
			for _, it := range pair.items {
				if !assigned[it.UserID] {
					continue
				}
				if !dateRe.MatchString(it.Date) || it.Count < 0 || it.Count > 10000000 {
					return model.SyncResponse{}, apiErr(400, "行为计数格式错误")
				}
				val := cleanActivityValue(it.Value)
				if val != "" && it.Count > 0 {
					if _, err := tx.Exec(
						`INSERT INTO activity_daily(date,node_id,user_id,kind,value,count) VALUES(?,?,?,?,?,?)
						 ON CONFLICT(date,node_id,user_id,kind,value) DO UPDATE SET
						 count=activity_daily.count+excluded.count`,
						it.Date, req.NodeID, it.UserID, pair.kind, val, it.Count,
					); err != nil {
						return model.SyncResponse{}, err
					}
				}
			}
		}
		if _, err := tx.Exec("UPDATE nodes SET last_report_id=? WHERE id=?", req.ReportID, req.NodeID); err != nil {
			return model.SyncResponse{}, err
		}
	}

	offset := s.tzOffset(tx)
	if req.Detach {
		if _, err := tx.Exec(
			"UPDATE nodes SET status='detached',token_hash=NULL,join_hash=NULL,join_expires=0,applied_revision=0,last_error='',service_running=0 WHERE id=?",
			req.NodeID,
		); err != nil {
			return model.SyncResponse{}, err
		}
		auditLog(tx, req.NodeID, "node.detached", nodeName+"：节点主动解绑，保留历史流量")
		if err := tx.Commit(); err != nil {
			return model.SyncResponse{}, err
		}
		return model.SyncResponse{
			Protocol: model.ProtocolVersion,
			NodeID:   req.NodeID,
			Revision: rev,
			TZOffset: offset,
			Users:    []model.ManagedUser{},
		}, nil
	}
	users, desiredHash, err := s.desiredUsers(tx, req.NodeID, offset)
	if err != nil {
		return model.SyncResponse{}, err
	}
	if desiredHash != oldHash {
		rev++
	}
	runningInt := 0
	if req.ServiceRunning {
		runningInt = 1
	}
	_, err = tx.Exec(
		`UPDATE nodes SET last_seen=?,agent_version=?,applied_revision=?,service_running=?,
		 last_error=?,revision=?,desired_hash=? WHERE id=?`,
		time.Now().Unix(), ver, req.AppliedRevision, runningInt, cleanError(req.LastError), rev, desiredHash, req.NodeID,
	)
	if err != nil {
		return model.SyncResponse{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.SyncResponse{}, err
	}
	return model.SyncResponse{
		Protocol: model.ProtocolVersion,
		NodeID:   req.NodeID,
		Revision: rev,
		TZOffset: offset,
		Users:    users,
	}, nil
}

func cleanActivityValue(raw string) string {
	s := strings.TrimSpace(raw)
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 253; i++ {
		if s[i] >= 32 && s[i] != 127 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
