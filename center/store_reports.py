from .constants import *
from .validators import *

class ReportsMixin:
    @staticmethod
    def _time_bounds(db):
        row = db.execute("SELECT value FROM settings WHERE key='timezone_offset'").fetchone()
        offset = int(row[0]) if row else 480
        tz = dt.timezone(dt.timedelta(minutes=offset))
        current = dt.datetime.now(tz)
        today = int(current.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
        month = int(current.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp())
        return offset, today, month

    @staticmethod
    def _sum(rows):
        up, down = 0, 0
        for row in rows:
            up += int(row[0])
            down += int(row[1])
        return {"up": up, "down": down, "total": up + down}

    @staticmethod
    def _period_usage(db, today, month):
        # Each node/user direction is bounded by its int64 lifetime total.
        # Merge these small groups in Python so cross-node sums stay exact.
        return db.execute("""
            SELECT user_id,SUM(up) up,SUM(down) down,
                   SUM(CASE WHEN ts>=? THEN up ELSE 0 END) today_up,
                   SUM(CASE WHEN ts>=? THEN down ELSE 0 END) today_down
            FROM usage WHERE ts>=? GROUP BY node_id,user_id
        """, (today, today, month))

    @staticmethod
    def _month_period(db, offset, today, selected=None):
        """Calendar months in the configured timezone, bounded by retained detail."""
        tz = dt.timezone(dt.timedelta(minutes=offset))
        current = dt.datetime.fromtimestamp(today, tz)
        latest = current.strftime("%Y-%m")
        cutoff = now() - DETAIL_RETENTION_DAYS * 86400
        oldest = db.execute("SELECT MIN(ts) FROM usage").fetchone()[0]
        first = dt.datetime.fromtimestamp(min(today, max(cutoff, oldest or today)), tz)
        first_index = first.year * 12 + first.month - 1
        last_index = current.year * 12 + current.month - 1
        months = [f"{index // 12:04d}-{index % 12 + 1:02d}" for index in range(last_index, first_index - 1, -1)]
        selected = latest if selected in (None, "latest") else selected
        if not isinstance(selected, str) or selected not in months:
            raise APIError(400, "该月份没有可查询的保留记录，请选择下拉框中的月份")
        year, month = map(int, selected.split("-"))
        start = dt.datetime(year, month, 1, tzinfo=tz)
        end = dt.datetime(year + (month == 12), month % 12 + 1, 1, tzinfo=tz)
        return {"month": selected, "months": months, "latest_month": latest,
                "start": int(start.timestamp()), "end": int(end.timestamp()),
                "partial": start.timestamp() < cutoff,
                "retained_since": dt.datetime.fromtimestamp(cutoff, tz).strftime("%Y-%m-%d %H:%M")}

    def list_users(self, selected_month=None):
        with self.read_transaction() as db:
            offset, today, month = self._time_bounds(db)
            period = self._month_period(db, offset, today, selected_month)
            rows = db.execute("SELECT u.id,u.name,u.enabled,u.deleted,u.origin_node,u.created_at,u.updated_at,COALESCE(p.quota_bytes,0) quota_bytes,COALESCE(p.quota_period,'monthly') quota_period FROM users u LEFT JOIN user_policies p ON p.user_id=u.id WHERE u.deleted=0 ORDER BY u.name COLLATE NOCASE").fetchall()
            result = []
            totals, today_values, month_values, period_values = {}, {}, {}, {}
            for r in db.execute("SELECT user_id,up,down FROM totals"):
                entry = totals.setdefault(r["user_id"], {"up": 0, "down": 0})
                entry["up"] += r["up"]
                entry["down"] += r["down"]
            # Scan once for the selected month and legacy today/current-month fields.
            # Group each direction per node/user to retain exact int64 sums in SQL.
            usage = db.execute("""
                SELECT user_id,
                       SUM(CASE WHEN ts>=? THEN up ELSE 0 END) month_up,
                       SUM(CASE WHEN ts>=? THEN down ELSE 0 END) month_down,
                       SUM(CASE WHEN ts>=? THEN up ELSE 0 END) today_up,
                       SUM(CASE WHEN ts>=? THEN down ELSE 0 END) today_down,
                       SUM(CASE WHEN ts>=? AND ts<? THEN up ELSE 0 END) period_up,
                       SUM(CASE WHEN ts>=? AND ts<? THEN down ELSE 0 END) period_down
                FROM usage WHERE ts>=? GROUP BY node_id,user_id
            """, (month, month, today, today, period["start"], period["end"],
                  period["start"], period["end"], min(month, period["start"])))
            for r in usage:
                uid = r["user_id"]
                today_values[uid] = today_values.get(uid, 0) + r["today_up"] + r["today_down"]
                month_values[uid] = month_values.get(uid, 0) + r["month_up"] + r["month_down"]
                entry = period_values.setdefault(uid, {"period_up": 0, "period_down": 0})
                entry["period_up"] += r["period_up"]
                entry["period_down"] += r["period_down"]
            assignments = {}
            for r in db.execute("SELECT a.user_id,n.id,n.name,n.status,n.revision,n.applied_revision,n.last_seen FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.active=1 AND n.status='active'"):
                assignments.setdefault(r["user_id"], []).append({k: r[k] for k in ("id", "name", "status", "revision", "applied_revision", "last_seen")})
            quota_values = self._quota_values(db) if any(row["quota_bytes"] for row in rows) else {}
            for row in rows:
                item = dict(row)
                item["enabled"], item["deleted"] = bool(item["enabled"]), bool(item["deleted"])
                item.update(totals.get(row["id"], {"up": 0, "down": 0}))
                item.update(total=item["up"] + item["down"], today=today_values.get(row["id"], 0), month=month_values.get(row["id"], 0), nodes=assignments.get(row["id"], []))
                item.update(period_values.get(row["id"], {"period_up": 0, "period_down": 0}))
                item["period_total"] = item["period_up"] + item["period_down"]
                item["quota_used"] = item["month"] if item["quota_period"] == "monthly" else item["total"]
                item["quota_blocked"] = bool(item["quota_bytes"] and item["quota_used"] >= item["quota_bytes"])
                if item["quota_bytes"]:
                    item.update(quota_values.get(row["id"], {}))
                result.append(item)
            return {"users": result, "timezone_offset": offset, "period": period,
                    "detail_retention_days": DETAIL_RETENTION_DAYS}

    def user_detail(self, uid):
        user_id_valid(uid)
        with self.read_transaction() as db:
            row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                raise APIError(404, "用户不存在")
            result = dict(row)
            policy = self._policy_readonly(db, uid)
            result.update(quota_bytes=policy["quota_bytes"], quota_period=policy["quota_period"])
            result["enabled"], result["deleted"] = bool(result["enabled"]), bool(result["deleted"])
            result["node_ids"] = [r[0] for r in db.execute("SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND a.active=1 AND n.status='active'", (uid,))]
            return result

    def list_nodes(self):
        with self.read_transaction() as db:
            result, totals = [], {}
            counts = {r["node_id"]: r["count"] for r in db.execute(
                "SELECT a.node_id,COUNT(*) count FROM assignments a JOIN users u ON u.id=a.user_id "
                "WHERE a.active=1 AND u.deleted=0 GROUP BY a.node_id")}
            for r in db.execute("SELECT node_id,up,down FROM totals"):
                entry = totals.setdefault(r["node_id"], {"up": 0, "down": 0, "total": 0})
                entry["up"] += r["up"]
                entry["down"] += r["down"]
                entry["total"] += r["up"] + r["down"]
            unconfirmed = {r[0] for r in db.execute("SELECT DISTINCT node_id FROM revoked_bindings WHERE confirmed_at=0")}
            for row in db.execute("SELECT * FROM nodes ORDER BY created_at DESC,id"):
                item = {k: row[k] for k in ("id", "name", "status", "hostname", "revision", "applied_revision", "last_seen", "agent_version", "last_error", "sample_error", "service_running", "last_sample_at", "pending_batches", "created_at", "approved_at", "join_expires", "pending_bytes", "conflict", "batch_error", "rejected", "inventory_error")}
                item["registered"] = bool(row["token_hash"])
                item["unconfirmed"] = row["id"] in unconfirmed
                item["online"] = bool(row["last_seen"] >= now() - 60 and item["registered"])
                item["service_running"] = bool(item["service_running"])
                inventory = json.loads(row["inventory"])
                item["inbounds"] = inventory.get("inbounds", [])
                item["pending_users"] = [{"name": u["name"], "uuid_hint": u["uuid"][:8] + "…"} for u in inventory.get("users", [])] if row["status"] == "pending" else []
                item["users_count"] = counts.get(row["id"], 0)
                item.update(totals.get(row["id"], {"up": 0, "down": 0, "total": 0}))
                result.append(item)
            return {"nodes": result, "server_time": now()}

    def overview(self):
        with self.read_transaction() as db:
            offset, today, month = self._time_bounds(db)
            all_totals = self._sum(db.execute("SELECT up,down FROM totals"))
            daily, monthly = {"up": 0, "down": 0, "total": 0}, {"up": 0, "down": 0, "total": 0}
            for r in self._period_usage(db, today, month):
                daily["up"] += r["today_up"]
                daily["down"] += r["today_down"]
                monthly["up"] += r["up"]
                monthly["down"] += r["down"]
            daily["total"] = daily["up"] + daily["down"]
            monthly["total"] = monthly["up"] + monthly["down"]
            nodes = db.execute("SELECT status,last_seen,revision,applied_revision,last_error,sample_error FROM nodes").fetchall()
            users = db.execute("SELECT COUNT(*),COALESCE(SUM(CASE WHEN u.enabled=1 AND COALESCE(p.quota_blocked,0)=0 THEN 1 ELSE 0 END),0) FROM users u LEFT JOIN user_policies p ON p.user_id=u.id WHERE u.deleted=0").fetchone()
            active = [n for n in nodes if n["status"] == "active"]
            return {"version": VERSION, "server_time": now(), "timezone_offset": offset,
                    "users": users[0], "enabled_users": users[1], "nodes": len(active),
                    "online_nodes": sum(n["last_seen"] >= now() - 60 for n in active),
                    "pending_nodes": sum(n["status"] == "created" for n in nodes),
                    "unsynced_nodes": sum(n["revision"] != n["applied_revision"] for n in active),
                    "error_nodes": sum(bool(n["last_error"] or n["sample_error"]) for n in active),
                    "lifetime": all_totals, "today": daily, "month": monthly,
                    "last_report_at": max((n["last_seen"] for n in nodes), default=0), "detail_retention_days": DETAIL_RETENTION_DAYS}

    def traffic(self, uid=None, node_id=None, days=30, selected_month=None):
        if uid:
            user_id_valid(uid)
        if node_id:
            node_id_valid(node_id)
        days = integer(days, "日期范围", 1, MAX_CHART_DAYS)
        clauses, params = [], []
        if uid:
            clauses.append("u.user_id=?")
            params.append(uid)
        if node_id:
            clauses.append("u.node_id=?")
            params.append(node_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.read_transaction() as db:
            offset, today, month = self._time_bounds(db)
            totals = self._sum(db.execute("SELECT u.up,u.down FROM totals u" + where, params))
            # Dates derive from sample timestamps, not upload arrival timestamps.
            start = today - (days - 1) * 86400
            end = today + 86400
            period = None
            if selected_month is not None:
                period = self._month_period(db, offset, today, selected_month)
                start, end = period["start"], period["end"]
                days = (end - start) // 86400
            range_where = where + (" AND " if where else " WHERE ") + "u.ts>=? AND u.ts<?"
            rows = db.execute(
                "SELECT u.node_id,(u.ts+?)/86400 day_index,SUM(u.up) up,SUM(u.down) down FROM usage u" +
                range_where + " GROUP BY u.node_id,u.user_id,day_index",
                [offset * 60] + params + [start, end])
            values, period_nodes = {}, {}
            for r in rows:
                entry = values.setdefault(r["day_index"], {"up": 0, "down": 0})
                entry["up"] += r["up"]
                entry["down"] += r["down"]
                if period is not None:
                    node_total = period_nodes.setdefault(r["node_id"], {"up": 0, "down": 0})
                    node_total["up"] += r["up"]
                    node_total["down"] += r["down"]
            daily = []
            for i in range(days):
                local_ts = start + i * 86400 + offset * 60
                key = dt.datetime.fromtimestamp(local_ts, dt.timezone.utc).strftime("%Y-%m-%d")
                entry = values.get(local_ts // 86400, {"up": 0, "down": 0})
                daily.append({"date": key, "up": entry["up"], "down": entry["down"], "total": entry["up"] + entry["down"]})
            if period is not None:
                period.update(self._sum((row["up"], row["down"]) for row in daily))
                names = {r["id"]: r["name"] for r in db.execute("SELECT id,name FROM nodes")}
                by_node = [{"id": ident, "name": names.get(ident, ident), **values,
                            "total": values["up"] + values["down"]}
                           for ident, values in period_nodes.items()]
                by_node.sort(key=lambda node: node["total"], reverse=True)
            else:
                node_totals = {}
                for r in db.execute("SELECT n.id,n.name,u.up,u.down FROM totals u JOIN nodes n ON n.id=u.node_id" + where + " ORDER BY n.id", params):
                    entry = node_totals.setdefault(r["id"], {"id": r["id"], "name": r["name"], "up": 0, "down": 0, "total": 0})
                    entry["up"] += r["up"]
                    entry["down"] += r["down"]
                    entry["total"] += r["up"] + r["down"]
                by_node = sorted(node_totals.values(), key=lambda n: n["total"], reverse=True)
            return {"lifetime": totals, "daily": daily, "by_node": by_node, "timezone_offset": offset,
                    "sample_time_basis": True, "detail_retention_days": DETAIL_RETENTION_DAYS,
                    "period": period}

    def logs(self):
        with self.connect() as db:
            return {"logs": [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]}

    def settings(self):
        with self.connect() as db:
            values = {r[0]: int(r[1]) if r[0] in ("timezone_offset", "activity_detail_days", "activity_summary_days") else r[1] for r in db.execute("SELECT key,value FROM settings")}
            values.setdefault("timezone_offset", 480)
            values.setdefault("activity_detail_days", 7)
            values.setdefault("activity_summary_days", 90)
            return values

    def save_settings(self, data, actor):
        if not isinstance(data, dict):
            raise APIError(400, "设置格式错误")
        with self.transaction() as db:
            if "timezone_offset" in data:
                offset = integer(data["timezone_offset"], "时区偏移", -720, 840)
                if offset % 15:
                    raise APIError(400, "时区偏移必须是 15 分钟的整数倍")
                db.execute("UPDATE settings SET value=? WHERE key='timezone_offset'", (str(offset),))
                self._refresh_quotas(db)
                self.audit(db, actor, "settings.timezone", f"UTC 偏移 {offset} 分钟")
            detail, summary = self._activity_retention(db)
            detail = integer(data.get("activity_detail_days", detail), "行为明细保留天数", 1, 30)
            summary = integer(data.get("activity_summary_days", summary), "行为汇总保留天数", detail, 90)
            for key, value in (("activity_detail_days", detail), ("activity_summary_days", summary)):
                if key in data:
                    db.execute("UPDATE settings SET value=? WHERE key=?", (str(value), key))
                    self.audit(db, actor, "settings.activity", key + "=" + str(value))
            for key, allowed in (("node_name_template", {"server", "inbound", "username", "index"}),
                                 ("clash_template", {"proxies", "proxy_names", "subscription_name", "group_name", "proxy_groups", "rules"})):
                if key not in data:
                    continue
                value = data[key]
                limit = 64000 if key == "clash_template" else 160
                if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 and c not in "\n\r\t" for c in value):
                    raise APIError(400, "模板为空、过长或包含无效字符")
                if key == "node_name_template" and any(c in value for c in "\n\r\t"):
                    raise APIError(400, "节点名称模板须为单行文本")
                fields = re.findall(r"\{\{(.*?)\}\}", value)
                if any(field not in allowed for field in fields):
                    raise APIError(400, "模板包含未知占位符")
                if key == "clash_template":
                    if fields.count("proxies") != 1:
                        raise APIError(400, "Clash 模板必须包含一个 {{proxies}} 占位符")
                    if any(line.strip() == "{{proxies}}" and line != "{{proxies}}" for line in value.splitlines()):
                        raise APIError(400, "{{proxies}} 占位符必须顶格独占一行，避免 YAML 缩进错位")
                db.execute("UPDATE settings SET value=? WHERE key=?", (value, key))
                self.audit(db, actor, "settings.subscription", "更新订阅模板")
        return {"ok": True}
