from .constants import *
from .validators import *


class UsersMixin:
    @staticmethod
    def _check_node_ids(db, node_ids):
        if not isinstance(node_ids, list) or len(node_ids) > 2000 or any(not isinstance(x, str) for x in node_ids) or len(set(node_ids)) != len(node_ids):
            raise APIError(400, "授权服务器列表格式不正确")
        for start in range(0, len(node_ids), 500):
            chunk = node_ids[start:start + 500]
            marks = ",".join("?" for _ in chunk)
            rows = db.execute(f"SELECT id FROM nodes WHERE status='active' AND id IN ({marks})", chunk).fetchall()
            if len(rows) != len(chunk):
                raise APIError(409, "服务器尚未接入或已解绑，请刷新授权列表")

    @staticmethod
    def _check_global_creds(db, uid, creds):
        for col in USER_CRED_FIELDS:
            val = creds[col]
            if col == "tuic_pass":
                continue
            hit = db.execute(f"SELECT name FROM users WHERE {col}=? AND id!=? LIMIT 1", (val, uid or "")).fetchone()
            if hit:
                raise APIError(409, f"用户 {hit['name']} 已使用相同 {col}，请先核实凭据")

    def save_user(self, data, actor, uid=None):
        if not isinstance(data, dict):
            raise APIError(400, "用户资料格式错误")
        if uid:
            user_id_valid(uid)
        with self.transaction() as db:
            old = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
            if uid and not old:
                raise APIError(404, "用户不存在")
            name = valid_name(data.get("name", old["name"] if old else None))
            reset = data.get("reset_credentials", False)
            boolean(reset, "重置凭据")
            creds = {
                "uuid": valid_uuid(str(uuid.uuid4()) if reset else data.get("uuid") or (old["uuid"] if old else str(uuid.uuid4()))),
                "tuic_pass": valid_tuic(secrets.token_urlsafe(24) if reset else data.get("tuic_pass") or (old["tuic_pass"] if old else secrets.token_urlsafe(24))),
                "ss2022_pass": valid_ss2022_pass(gen_ss2022_pass() if reset else data.get("ss2022_pass") or (old["ss2022_pass"] if old else gen_ss2022_pass())),
                "snell_userkey": valid_snell_userkey(gen_snell_userkey() if reset else data.get("snell_userkey") or (old["snell_userkey"] if old else gen_snell_userkey())),
            }
            enabled = boolean(data.get("enabled", bool(old["enabled"]) if old else True), "启用状态")
            quota = integer(data.get("quota_bytes", old["quota_bytes"] if old else 0), "流量额度", 0)
            quota_period = data.get("quota_period", old["quota_period"] if old else "monthly")
            if quota_period not in ("monthly", "total"):
                raise APIError(400, "额度周期必须为每月或累计")
            before = {
                r[0]
                for r in db.execute(
                    "SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND n.status='active'",
                    (uid,),
                )
            } if uid else set()
            node_ids = data.get("node_ids", sorted(before))
            self._check_node_ids(db, node_ids)
            if db.execute("SELECT 1 FROM users WHERE name=? AND id!=?", (name, uid or "")).fetchone():
                raise APIError(409, "用户名已存在")
            self._check_global_creds(db, uid, creds)
            changed = (
                not old
                or old["name"] != name
                or any(old[k] != creds[k] for k in USER_CRED_FIELDS)
                or bool(old["enabled"]) != enabled
                or before != set(node_ids)
                or old["quota_bytes"] != quota
                or old["quota_period"] != quota_period
            )
            ts = now()
            uid = uid or "u_" + uuid.uuid4().hex
            if old:
                db.execute(
                    """UPDATE users SET name=?,uuid=?,tuic_pass=?,ss2022_pass=?,snell_userkey=?,
                       enabled=?,quota_bytes=?,quota_period=?,updated_at=? WHERE id=?""",
                    (name, creds["uuid"], creds["tuic_pass"], creds["ss2022_pass"], creds["snell_userkey"], int(enabled), quota, quota_period, ts, uid),
                )
            else:
                db.execute(
                    """INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,
                       subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,'plzquick',1,0,?,?)""",
                    (uid, name, creds["uuid"], creds["tuic_pass"], creds["ss2022_pass"], creds["snell_userkey"], int(enabled), quota, quota_period, secrets.token_urlsafe(32), ts, ts),
                )
            db.execute("DELETE FROM assignments WHERE user_id=? AND node_id IN (SELECT id FROM nodes WHERE status='active')", (uid,))
            for ident in node_ids:
                db.execute("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", (uid, ident))
            if changed:
                self.audit(db, actor, "user.update" if old else "user.create", f"{name}：{'启用' if enabled else '禁用'}，授权 {len(node_ids)} 台服务器" + ("，重置凭据" if reset else ""))
            requires_sync = bool(changed and (before or node_ids))
        return {"id": uid, "ok": True, "changed": bool(changed), "requires_sync": requires_sync}

    def delete_user(self, uid, actor):
        user_id_valid(uid)
        with self.transaction() as db:
            user = db.execute("SELECT name FROM users WHERE id=?", (uid,)).fetchone()
            if not user:
                raise APIError(404, "用户不存在")
            db.execute("DELETE FROM users WHERE id=?", (uid,))
            self.audit(db, actor, "user.delete", user["name"] + "：永久删除用户、授权、流量和订阅")
        return {"ok": True}

    def _quota_values(self, db, offset=None, uid=None):
        if offset is None:
            offset = self._tz_offset(db)
        tz = dt.timezone(dt.timedelta(minutes=offset))
        today = dt.datetime.now(tz).date()
        month_start = today.replace(day=1).isoformat()
        next_year = today.year + (1 if today.month == 12 else 0)
        next_month = 1 if today.month == 12 else today.month + 1
        next_month_dt = dt.datetime(next_year, next_month, 1, tzinfo=tz)
        month_end = next_month_dt.date().isoformat()
        reset_ts = int(next_month_dt.timestamp())

        args = (uid,) if uid else ()
        rows = db.execute("SELECT id,quota_bytes,quota_period FROM users" + (" WHERE id=?" if uid else ""), args).fetchall()
        values = {
            r["id"]: {
                "quota_bytes": r["quota_bytes"],
                "quota_period": r["quota_period"],
                "quota_up": 0,
                "quota_down": 0,
                "quota_reset": reset_ts if r["quota_period"] == "monthly" else 0,
            }
            for r in rows
        }
        where_uid = " AND t.user_id=?" if uid else ""
        for r in db.execute(f"SELECT t.user_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t JOIN users u ON u.id=t.user_id WHERE u.quota_period='total'{where_uid} GROUP BY t.user_id", args):
            if r["user_id"] in values:
                values[r["user_id"]]["quota_up"] += r["up"] or 0
                values[r["user_id"]]["quota_down"] += r["down"] or 0
        for r in db.execute(f"SELECT t.user_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t JOIN users u ON u.id=t.user_id WHERE u.quota_period='monthly' AND t.date>=? AND t.date<?{where_uid} GROUP BY t.user_id", (month_start, month_end) + args):
            if r["user_id"] in values:
                values[r["user_id"]]["quota_up"] += r["up"] or 0
                values[r["user_id"]]["quota_down"] += r["down"] or 0
        for entry in values.values():
            entry["quota_used"] = entry["quota_up"] + entry["quota_down"]
            entry["quota_blocked"] = bool(entry["quota_bytes"] and entry["quota_used"] >= entry["quota_bytes"])
            entry["quota_remaining"] = max(0, entry["quota_bytes"] - entry["quota_used"]) if entry["quota_bytes"] else None
        return values
