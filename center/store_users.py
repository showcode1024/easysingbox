from .constants import *
from .validators import *

class UsersMixin:
    @staticmethod
    def _check_assignments(db, uid, user_uuid, ss2022_pass, snell_userkey, node_ids):
        if not isinstance(node_ids, list) or len(node_ids) > 2000 or any(not isinstance(x, str) for x in node_ids) or len(set(node_ids)) != len(node_ids):
            raise APIError(400, "授权服务器列表格式不正确")
        checks = (
            ("uuid", user_uuid, "UUID"),
            ("ss2022_pass", ss2022_pass, "SS-2022 密钥"),
            ("snell_userkey", snell_userkey, "Snell UserKey"),
        )
        # Batch lookups stay within the SQLite 3.24 bind parameter limit.
        for start in range(0, len(node_ids), 500):
            ids = node_ids[start:start + 500]
            params = ",".join("?" for _ in ids)
            available = db.execute(f"SELECT id FROM nodes WHERE status='active' AND id IN ({params})", ids).fetchall()
            if len(available) != len(ids):
                raise APIError(409, "服务器尚未接管或已撤销，请刷新授权列表")
            for col, val, label in checks:
                collision = db.execute(f"""SELECT u.name FROM users u JOIN assignments a ON a.user_id=u.id
                    WHERE a.node_id IN ({params}) AND a.active=1 AND u.deleted=0 AND u.{col}=? AND u.id!=? LIMIT 1""",
                    (*ids, val, uid or "")).fetchone()
                if collision:
                    raise APIError(409, f"同一服务器的用户 {collision['name']} 已使用相同 {label}，请先核实凭据")
        # Also verify credential uniqueness against nodes still awaiting initial confirmation.
        if uid or node_ids:
            for col, val, label in checks:
                created_hit = db.execute(
                    f"""SELECT u.name FROM users u JOIN assignments a ON a.user_id=u.id
                        JOIN nodes n ON n.id=a.node_id
                        WHERE n.status='created' AND n.token_hash IS NOT NULL
                          AND a.active=1 AND u.deleted=0 AND u.{col}=? AND u.id!=? LIMIT 1""",
                    (val, uid or ""),
                ).fetchone()
                if created_hit:
                    raise APIError(409, f"待确认服务器上的用户 {created_hit['name']} 已使用相同 {label}，请先核实凭据")

    def save_user(self, data, actor, uid=None):
        if not isinstance(data, dict):
            raise APIError(400, "用户资料格式错误")
        if uid:
            user_id_valid(uid)
        with self.transaction(notify=True) as db:
            old = db.execute("SELECT * FROM users WHERE id=? AND deleted=0", (uid,)).fetchone() if uid else None
            if uid and not old:
                raise APIError(404, "用户不存在或已删除")
            name = valid_name(data.get("name", old["name"] if old else None))
            reset = data.get("reset_credentials", False)
            boolean(reset, "重置凭据")
            user_uuid = valid_uuid(str(uuid.uuid4()) if reset else data.get("uuid") or (old["uuid"] if old else str(uuid.uuid4())))
            tuic_pass = valid_tuic(secrets.token_urlsafe(24) if reset else data.get("tuic_pass") or (old["tuic_pass"] if old else secrets.token_urlsafe(24)))
            ss2022_pass = valid_ss2022_pass(gen_ss2022_pass() if reset else data.get("ss2022_pass") or (old["ss2022_pass"] if old and old["ss2022_pass"] else gen_ss2022_pass()))
            snell_userkey = valid_snell_userkey(gen_snell_userkey() if reset else data.get("snell_userkey") or (old["snell_userkey"] if old and old["snell_userkey"] else gen_snell_userkey()))
            enabled = boolean(data.get("enabled", bool(old["enabled"]) if old else True), "启用状态")
            policy = self._policy(db, uid) if old else None
            quota = integer(data.get("quota_bytes", policy["quota_bytes"] if policy else 0), "流量额度", 0)
            quota_period = data.get("quota_period", policy["quota_period"] if policy else "monthly")
            if quota_period not in ("monthly", "total"):
                raise APIError(400, "额度周期必须为每月或累计")
            before = {r[0] for r in db.execute("SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND a.active=1 AND n.status='active'", (uid,))} if uid else set()
            node_ids = data.get("node_ids", sorted(before))
            self._check_assignments(db, uid, user_uuid, ss2022_pass, snell_userkey, node_ids)
            duplicate = db.execute("SELECT 1 FROM users WHERE name=? AND id!=?", (name, uid or "")).fetchone()
            if duplicate:
                raise APIError(409, "用户名已存在")
            proxy_changed = not old or any((
                old["name"] != name,
                old["uuid"] != user_uuid,
                old["tuic_pass"] != tuic_pass,
                old["ss2022_pass"] != ss2022_pass,
                old["snell_userkey"] != snell_userkey,
                bool(old["enabled"]) != enabled,
            ))
            changed = proxy_changed or before != set(node_ids) or policy["quota_bytes"] != quota or policy["quota_period"] != quota_period
            created_ids = {r[0] for r in db.execute(
                "SELECT n.id FROM nodes n JOIN assignments a ON a.node_id=n.id WHERE n.status='created' AND n.token_hash IS NOT NULL AND a.user_id=? AND a.active=1",
                (uid,),
            )} if uid else set()
            touched_ids = before | set(node_ids) | created_ids
            revisions = {r["id"]: r["revision"] for r in db.execute("SELECT id,revision FROM nodes") if r["id"] in touched_ids}
            uid = uid or "u_" + uuid.uuid4().hex
            if old:
                db.execute("UPDATE users SET name=?,uuid=?,tuic_pass=?,ss2022_pass=?,snell_userkey=?,enabled=?,updated_at=? WHERE id=?", (name, user_uuid, tuic_pass, ss2022_pass, snell_userkey, int(enabled), now(), uid))
            else:
                db.execute("INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,deleted,origin_node,created_at,updated_at) VALUES(?,?,?,?,?,?,?,0,NULL,?,?)", (uid, name, user_uuid, tuic_pass, ss2022_pass, snell_userkey, int(enabled), now(), now()))
            self._policy(db, uid)
            db.execute("UPDATE user_policies SET quota_bytes=?,quota_period=? WHERE user_id=?", (quota, quota_period, uid))
            db.execute("UPDATE assignments SET active=0 WHERE user_id=? AND node_id IN (SELECT id FROM nodes WHERE status='active')", (uid,))
            if proxy_changed:
                db.execute("""UPDATE nodes SET revision=revision+1 WHERE status='created' AND token_hash IS NOT NULL
                              AND id IN (SELECT node_id FROM assignments WHERE user_id=? AND active=1)""", (uid,))
            for ident in node_ids:
                db.execute("INSERT INTO assignments VALUES(?,?,1,?,?) ON CONFLICT(user_id,node_id) DO UPDATE SET active=1,last_active=excluded.last_active", (uid, ident, now(), now()))
            if changed:
                for ident in (before | set(node_ids) if proxy_changed else before ^ set(node_ids)):
                    db.execute("UPDATE nodes SET revision=revision+1 WHERE id=? AND status='active'", (ident,))
                self.audit(db, actor, "user.update" if old else "user.create", f"{name}：{'启用' if enabled else '禁用'}，授权 {len(node_ids)} 台服务器" + ("，重置凭据" if reset else ""))
            self._refresh_quotas(db)
            requires_sync = any(r["id"] in revisions and r["revision"] != revisions[r["id"]] for r in db.execute("SELECT id,revision FROM nodes"))
        return {"id": uid, "ok": True, "changed": bool(changed), "requires_sync": requires_sync}

    @staticmethod
    def _purge_user(db, uid):
        db.execute("INSERT OR IGNORE INTO removed_users SELECT user_id,node_id FROM assignments WHERE user_id=?", (uid,))
        db.execute("DELETE FROM activity_hourly WHERE user_id=?", (uid,))
        db.execute("UPDATE nodes SET revision=revision+1 WHERE token_hash IS NOT NULL AND id IN (SELECT node_id FROM assignments WHERE user_id=? AND active=1)", (uid,))
        for table in ("user_policies", "assignments", "usage", "totals"):
            db.execute(f"DELETE FROM {table} WHERE user_id=?", (uid,))
        for node in db.execute("SELECT id,inventory FROM nodes WHERE inventory LIKE '%\"imported\"%'").fetchall():
            inventory = json.loads(node["inventory"])
            imported = inventory.get("imported", [])
            if any(item["id"] == uid for item in imported):
                inventory["imported"] = [item for item in imported if item["id"] != uid]
                db.execute("UPDATE nodes SET inventory=? WHERE id=?", (canonical(inventory), node["id"]))
        db.execute("DELETE FROM users WHERE id=?", (uid,))

    def delete_user(self, uid, actor):
        user_id_valid(uid)
        with self.transaction(notify=True) as db:
            user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not user:
                raise APIError(404, "用户不存在")
            self._purge_user(db, uid)
            self.audit(db, actor, "user.delete", user["name"] + "：永久删除用户、授权、流量和订阅")
        return {"ok": True}

    @staticmethod
    def _policy(db, uid):
        db.execute("INSERT OR IGNORE INTO user_policies(user_id,subscription_token) VALUES(?,?)",
                   (uid, secrets.token_urlsafe(32)))
        return db.execute("SELECT * FROM user_policies WHERE user_id=?", (uid,)).fetchone()

    @staticmethod
    def _policy_readonly(db, uid):
        row = db.execute("SELECT * FROM user_policies WHERE user_id=?", (uid,)).fetchone()
        if row:
            return row
        return {
            "user_id": uid,
            "quota_bytes": 0,
            "quota_period": "monthly",
            "quota_blocked": 0,
            "subscription_token": "",
            "subscription_name": "plzquick",
            "subscription_enabled": 1,
            "subscription_expires_at": 0,
        }

    def _quota_values(self, db, bounds=None, uid=None):
        offset, today, month = bounds if bounds is not None else self._time_bounds(db)
        tz = dt.timezone(dt.timedelta(minutes=offset))
        current = dt.datetime.fromtimestamp(month, tz)
        end = int(dt.datetime(current.year + (current.month == 12), current.month % 12 + 1, 1, tzinfo=tz).timestamp())
        query_args = (uid,) if uid else ()
        values = {r["user_id"]: {"quota_bytes": r["quota_bytes"], "quota_period": r["quota_period"],
                                   "quota_up": 0, "quota_down": 0,
                                   "quota_reset": end if r["quota_period"] == "monthly" else 0}
                  for r in db.execute("SELECT p.* FROM user_policies p JOIN users u ON u.id=p.user_id WHERE u.deleted=0" + (" AND p.user_id=?" if uid else ""), query_args)}
        for r in db.execute("SELECT t.user_id,t.up,t.down FROM totals t JOIN user_policies p ON p.user_id=t.user_id WHERE p.quota_period='total'" + (" AND t.user_id=?" if uid else ""), query_args):
            if r["user_id"] in values:
                entry = values[r["user_id"]]
                entry["quota_up"] += r["up"]
                entry["quota_down"] += r["down"]
        for r in db.execute("SELECT u.user_id,SUM(u.up) up,SUM(u.down) down FROM usage u JOIN user_policies p ON p.user_id=u.user_id WHERE p.quota_period='monthly' AND u.ts>=? AND u.ts<?" + (" AND u.user_id=?" if uid else "") + " GROUP BY u.node_id,u.user_id", (month, end) + query_args):
            if r["user_id"] in values:
                entry = values[r["user_id"]]
                entry["quota_up"] += r["up"]
                entry["quota_down"] += r["down"]
        for entry in values.values():
            entry["quota_used"] = entry["quota_up"] + entry["quota_down"]
            entry["quota_blocked"] = bool(entry["quota_bytes"] and entry["quota_used"] >= entry["quota_bytes"])
            entry["quota_remaining"] = max(0, entry["quota_bytes"] - entry["quota_used"]) if entry["quota_bytes"] else None
        return values

    def _refresh_quotas_checked(self, db, bounds=None):
        offset, today, month = bounds if bounds is not None else self._time_bounds(db)
        values = self._quota_values(db, (offset, today, month))
        revision_bumped = False
        for policy in db.execute("SELECT p.user_id,p.quota_blocked,u.enabled FROM user_policies p JOIN users u ON u.id=p.user_id").fetchall():
            entry = values.get(policy["user_id"])
            if entry and bool(policy["quota_blocked"]) != entry["quota_blocked"]:
                db.execute("UPDATE user_policies SET quota_blocked=? WHERE user_id=?", (int(entry["quota_blocked"]), policy["user_id"]))
                if policy["enabled"]:
                    cur = db.execute("UPDATE nodes SET revision=revision+1 WHERE token_hash IS NOT NULL AND id IN (SELECT node_id FROM assignments WHERE user_id=? AND active=1)", (policy["user_id"],))
                    revision_bumped = revision_bumped or bool(cur.rowcount)
        return values, revision_bumped, (offset, month)

    def _refresh_quotas(self, db):
        values, _, period = self._refresh_quotas_checked(db)
        self._last_quota_period = period
        return values
