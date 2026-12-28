from .constants import *
from .validators import *


class ActivityMixin:
    @staticmethod
    def _activity_retention(db):
        row = db.execute("SELECT value FROM settings WHERE key='activity_retention_days'").fetchone()
        val = int(row[0]) if row else DEFAULT_ACTIVITY_RETENTION_DAYS
        return max(1, min(90, val))

    def activity(self, query):
        uid, nid, search = (query.get(key, [""])[0] for key in ("user_id", "node_id", "q"))
        if uid:
            user_id_valid(uid)
        if nid:
            node_id_valid(nid)
        search = text_value(search, "搜索域名", 0, 100)
        try:
            days = integer(int(query.get("days", ["7"])[0]), "时间范围", 1, 90)
        except (ValueError, TypeError):
            raise APIError(400, "时间范围不合法")

        with self.read_transaction() as db:
            retention = self._activity_retention(db)
            days = min(days, retention)
            offset = self._tz_offset(db)
            tz = dt.timezone(dt.timedelta(minutes=offset))
            today = dt.datetime.now(tz).date()
            since = (today - dt.timedelta(days=days - 1)).isoformat()

            conds = ["date>=?"]
            params = [since]
            if uid:
                conds.append("user_id=?")
                params.append(uid)
            if nid:
                conds.append("node_id=?")
                params.append(nid)
            base_where = " AND ".join(conds)

            domain_where = base_where + " AND kind='domain'"
            domain_params = list(params)
            if search:
                domain_where += " AND instr(lower(value),lower(?))>0"
                domain_params.append(search)

            daily_map = {
                r["date"]: r["cnt"]
                for r in db.execute(
                    f"SELECT date,SUM(count) cnt FROM activity_daily WHERE {domain_where} GROUP BY date ORDER BY date",
                    domain_params,
                )
            }
            daily = []
            for i in range(days):
                day_str = (today - dt.timedelta(days=days - 1 - i)).isoformat()
                daily.append({"date": day_str, "count": daily_map.get(day_str, 0)})

            domain_hits = sum(r["count"] for r in daily)
            unique_domains = db.execute(
                f"SELECT COUNT(DISTINCT value) FROM activity_daily WHERE {domain_where}",
                domain_params,
            ).fetchone()[0]
            unique_ips = db.execute(
                f"SELECT COUNT(DISTINCT value) FROM activity_daily WHERE {base_where} AND kind='source_ip'",
                params,
            ).fetchone()[0]
            last_date = db.execute(
                f"SELECT MAX(date) FROM activity_daily WHERE {base_where}",
                params,
            ).fetchone()[0] or ""

            domains = [
                dict(r)
                for r in db.execute(
                    f"SELECT value name,SUM(count) count FROM activity_daily WHERE {domain_where} GROUP BY value ORDER BY count DESC,value LIMIT 20",
                    domain_params,
                )
            ]
            sources = [
                dict(r)
                for r in db.execute(
                    f"SELECT value name,SUM(count) count FROM activity_daily WHERE {base_where} AND kind='source_ip' GROUP BY value ORDER BY count DESC,value LIMIT 20",
                    params,
                )
            ]
            users = [dict(r) for r in db.execute("SELECT id,name FROM users ORDER BY name COLLATE NOCASE")]
            nodes = [dict(r) for r in db.execute("SELECT id,name FROM nodes ORDER BY name COLLATE NOCASE")]

        return {
            "summary": {
                "domain_hits": domain_hits,
                "unique_domains": unique_domains,
                "unique_ips": unique_ips,
                "last_date": last_date,
            },
            "daily": daily,
            "domains": domains,
            "sources": sources,
            "users": users,
            "nodes": nodes,
            "days": days,
            "retention_days": retention,
            "timezone_offset": offset,
        }
