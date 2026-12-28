from .constants import *
from .validators import *


class ReportsMixin:
    @classmethod
    def _time_bounds(cls, db):
        offset = cls._tz_offset(db)
        tz = dt.timezone(dt.timedelta(minutes=offset))
        today_date = dt.datetime.now(tz).date()
        month_start = today_date.replace(day=1).isoformat()
        next_year = today_date.year + (1 if today_date.month == 12 else 0)
        next_month = 1 if today_date.month == 12 else today_date.month + 1
        month_end = dt.date(next_year, next_month, 1).isoformat()
        return offset, today_date, month_start, month_end

    @staticmethod
    def _sum(rows):
        up, down = 0, 0
        for row in rows:
            up += int(row[0] or 0)
            down += int(row[1] or 0)
        return {"up": up, "down": down, "total": up + down}

    @staticmethod
    def _month_period(db, offset, today_date, selected=None):
        latest = today_date.strftime("%Y-%m")
        cutoff = (today_date - dt.timedelta(days=TRAFFIC_RETENTION_DAYS)).isoformat()
        oldest = db.execute("SELECT MIN(date) FROM traffic_daily").fetchone()[0]
        first_str = min(today_date.isoformat(), max(cutoff, oldest or today_date.isoformat()))
        first_date = dt.date.fromisoformat(first_str)
        first_index = first_date.year * 12 + first_date.month - 1
        last_index = today_date.year * 12 + today_date.month - 1
        months = [f"{idx // 12:04d}-{idx % 12 + 1:02d}" for idx in range(last_index, first_index - 1, -1)]
        selected = latest if selected in (None, "latest") else selected
        if not isinstance(selected, str) or selected not in months:
            raise APIError(400, "该月份没有可查询的保留记录，请选择下拉框中的月份")
        year, month = map(int, selected.split("-"))
        start_date = dt.date(year, month, 1)
        next_year = year + (1 if month == 12 else 0)
        next_month = 1 if month == 12 else month + 1
        end_date = dt.date(next_year, next_month, 1)
        return {
            "month": selected,
            "months": months,
            "latest_month": latest,
            "start": start_date.isoformat(),
            "end": end_date.isoformat(),
            "partial": start_date.isoformat() < cutoff,
            "retained_since": cutoff,
        }

    def list_users(self, selected_month=None):
        with self.read_transaction() as db:
            offset, today_date, month_start, month_end = self._time_bounds(db)
            today_str = today_date.isoformat()
            period = self._month_period(db, offset, today_date, selected_month)
            rows = db.execute(
                """SELECT id,name,enabled,created_at,updated_at,quota_bytes,quota_period
                   FROM users ORDER BY name COLLATE NOCASE"""
            ).fetchall()
            totals, today_vals, month_vals, period_vals = {}, {}, {}, {}
            for r in db.execute("SELECT user_id,SUM(up) up,SUM(down) down FROM traffic_daily GROUP BY user_id"):
                totals[r["user_id"]] = {"up": r["up"] or 0, "down": r["down"] or 0}
            for r in db.execute(
                """SELECT user_id,
                          SUM(CASE WHEN date=? THEN up+down ELSE 0 END) today_total,
                          SUM(CASE WHEN date>=? AND date<? THEN up+down ELSE 0 END) month_total,
                          SUM(CASE WHEN date>=? AND date<? THEN up ELSE 0 END) period_up,
                          SUM(CASE WHEN date>=? AND date<? THEN down ELSE 0 END) period_down
                   FROM traffic_daily GROUP BY user_id""",
                (today_str, month_start, month_end, period["start"], period["end"], period["start"], period["end"]),
            ):
                uid = r["user_id"]
                today_vals[uid] = r["today_total"] or 0
                month_vals[uid] = r["month_total"] or 0
                period_vals[uid] = {"period_up": r["period_up"] or 0, "period_down": r["period_down"] or 0}
            assignments = {}
            for r in db.execute(
                """SELECT a.user_id,n.id,n.name,n.status,n.revision,n.applied_revision,n.last_seen
                   FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE n.status='active'"""
            ):
                assignments.setdefault(r["user_id"], []).append(
                    {k: r[k] for k in ("id", "name", "status", "revision", "applied_revision", "last_seen")}
                )
            quota_values = self._quota_values(db, offset=offset)
            result = []
            for row in rows:
                item = dict(row)
                item["enabled"] = bool(item["enabled"])
                item.update(totals.get(row["id"], {"up": 0, "down": 0}))
                item["total"] = item["up"] + item["down"]
                item["today"] = today_vals.get(row["id"], 0)
                item["month"] = month_vals.get(row["id"], 0)
                item["nodes"] = assignments.get(row["id"], [])
                pv = period_vals.get(row["id"], {"period_up": 0, "period_down": 0})
                item.update(pv)
                item["period_total"] = pv["period_up"] + pv["period_down"]
                item.update(quota_values.get(row["id"], {}))
                result.append(item)
            return {
                "users": result,
                "timezone_offset": offset,
                "period": period,
                "detail_retention_days": TRAFFIC_RETENTION_DAYS,
            }

    def user_detail(self, uid):
        user_id_valid(uid)
        with self.read_transaction() as db:
            row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                raise APIError(404, "用户不存在")
            result = dict(row)
            result["enabled"] = bool(result["enabled"])
            result["subscription_enabled"] = bool(result["subscription_enabled"])
            result["node_ids"] = [
                r[0]
                for r in db.execute(
                    "SELECT a.node_id FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=? AND n.status='active'",
                    (uid,),
                )
            ]
            return result

    def list_nodes(self):
        with self.read_transaction() as db:
            cutoff = now() - ONLINE_SECONDS
            counts = {
                r["node_id"]: r["count"]
                for r in db.execute("SELECT node_id,COUNT(*) count FROM assignments GROUP BY node_id")
            }
            totals = {
                r["node_id"]: {"up": r["up"] or 0, "down": r["down"] or 0, "total": (r["up"] or 0) + (r["down"] or 0)}
                for r in db.execute("SELECT node_id,SUM(up) up,SUM(down) down FROM traffic_daily GROUP BY node_id")
            }
            result = []
            for row in db.execute("SELECT * FROM nodes ORDER BY created_at DESC,id"):
                item = {
                    k: row[k]
                    for k in (
                        "id", "name", "status", "hostname", "agent_version",
                        "revision", "applied_revision", "last_seen", "service_running",
                        "last_error", "created_at", "join_expires",
                    )
                }
                item["registered"] = bool(row["token_hash"])
                item["online"] = bool(row["status"] == "active" and row["last_seen"] >= cutoff)
                item["service_running"] = bool(row["service_running"])
                item["inbounds"] = json.loads(row["inbounds"] or "[]")
                item["users_count"] = counts.get(row["id"], 0)
                item.update(totals.get(row["id"], {"up": 0, "down": 0, "total": 0}))
                result.append(item)
            return {"nodes": result, "server_time": now()}

    def overview(self):
        with self.read_transaction() as db:
            offset, today_date, month_start, month_end = self._time_bounds(db)
            today_str = today_date.isoformat()
            lifetime = self._sum(db.execute("SELECT SUM(up),SUM(down) FROM traffic_daily"))
            daily = self._sum(db.execute("SELECT SUM(up),SUM(down) FROM traffic_daily WHERE date=?", (today_str,)))
            monthly = self._sum(
                db.execute("SELECT SUM(up),SUM(down) FROM traffic_daily WHERE date>=? AND date<?", (month_start, month_end))
            )
            nodes = db.execute("SELECT status,last_seen,revision,applied_revision,last_error FROM nodes").fetchall()
            quotas = self._quota_values(db, offset=offset)
            users_rows = db.execute("SELECT id,enabled FROM users").fetchall()
            enabled_users = sum(1 for u in users_rows if u["enabled"] and not quotas.get(u["id"], {}).get("quota_blocked"))
            active = [n for n in nodes if n["status"] == "active"]
            cutoff = now() - ONLINE_SECONDS
            return {
                "version": VERSION,
                "server_time": now(),
                "timezone_offset": offset,
                "users": len(users_rows),
                "enabled_users": enabled_users,
                "nodes": len(active),
                "online_nodes": sum(1 for n in active if n["last_seen"] >= cutoff),
                "pending_nodes": sum(1 for n in nodes if n["status"] == "unjoined"),
                "unsynced_nodes": sum(1 for n in active if n["revision"] != n["applied_revision"]),
                "error_nodes": sum(1 for n in active if n["last_error"]),
                "lifetime": lifetime,
                "today": daily,
                "month": monthly,
                "last_report_at": max((n["last_seen"] for n in nodes), default=0),
                "detail_retention_days": TRAFFIC_RETENTION_DAYS,
            }

    def traffic(self, uid=None, node_id=None, days=30, selected_month=None):
        if uid:
            user_id_valid(uid)
        if node_id:
            node_id_valid(node_id)
        days = integer(days, "日期范围", 1, MAX_CHART_DAYS)
        clauses, params = [], []
        if uid:
            clauses.append("t.user_id=?")
            params.append(uid)
        if node_id:
            clauses.append("t.node_id=?")
            params.append(node_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.read_transaction() as db:
            offset, today_date, _, _ = self._time_bounds(db)
            totals = self._sum(db.execute("SELECT SUM(t.up),SUM(t.down) FROM traffic_daily t" + where, params))
            period = None
            if selected_month is not None:
                period = self._month_period(db, offset, today_date, selected_month)
                start_str, end_str = period["start"], period["end"]
                start_date = dt.date.fromisoformat(start_str)
                end_date = dt.date.fromisoformat(end_str)
                num_days = (end_date - start_date).days
            else:
                start_date = today_date - dt.timedelta(days=days - 1)
                end_date = today_date + dt.timedelta(days=1)
                start_str, end_str = start_date.isoformat(), end_date.isoformat()
                num_days = days
            range_where = where + (" AND " if where else " WHERE ") + "t.date>=? AND t.date<?"
            day_map = {}
            for r in db.execute(
                f"SELECT t.date,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t{range_where} GROUP BY t.date",
                params + [start_str, end_str],
            ):
                day_map[r["date"]] = {"up": r["up"] or 0, "down": r["down"] or 0}
            daily = []
            for i in range(num_days):
                key = (start_date + dt.timedelta(days=i)).isoformat()
                entry = day_map.get(key, {"up": 0, "down": 0})
                daily.append({"date": key, "up": entry["up"], "down": entry["down"], "total": entry["up"] + entry["down"]})
            names = {r["id"]: r["name"] for r in db.execute("SELECT id,name FROM nodes")}
            if period is not None:
                period.update(self._sum((row["up"], row["down"]) for row in daily))
                node_rows = db.execute(
                    f"SELECT t.node_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t{range_where} GROUP BY t.node_id",
                    params + [start_str, end_str],
                )
            else:
                node_rows = db.execute(
                    f"SELECT t.node_id,SUM(t.up) up,SUM(t.down) down FROM traffic_daily t{where} GROUP BY t.node_id",
                    params,
                )
            by_node = [
                {
                    "id": r["node_id"],
                    "name": names.get(r["node_id"], r["node_id"]),
                    "up": r["up"] or 0,
                    "down": r["down"] or 0,
                    "total": (r["up"] or 0) + (r["down"] or 0),
                }
                for r in node_rows
            ]
            by_node.sort(key=lambda n: n["total"], reverse=True)
            return {
                "lifetime": totals,
                "daily": daily,
                "by_node": by_node,
                "timezone_offset": offset,
                "detail_retention_days": TRAFFIC_RETENTION_DAYS,
                "period": period,
            }

    def logs(self):
        with self.connect() as db:
            return {"logs": [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]}

    def settings(self):
        with self.connect() as db:
            values = {
                r[0]: int(r[1]) if r[0] in ("timezone_offset", "activity_retention_days") else r[1]
                for r in db.execute("SELECT key,value FROM settings")
            }
            values.setdefault("timezone_offset", 480)
            values.setdefault("activity_retention_days", DEFAULT_ACTIVITY_RETENTION_DAYS)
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
                self.audit(db, actor, "settings.timezone", f"UTC 偏移 {offset} 分钟")
            if "activity_retention_days" in data:
                days = integer(data["activity_retention_days"], "行为记录保留天数", 1, 90)
                db.execute("UPDATE settings SET value=? WHERE key='activity_retention_days'", (str(days),))
                self.audit(db, actor, "settings.activity", f"activity_retention_days={days}")
            for key, allowed in (
                ("node_name_template", {"server", "inbound", "username", "index"}),
                ("clash_template", {"proxies", "proxy_names", "subscription_name", "group_name", "proxy_groups", "rules"}),
            ):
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
