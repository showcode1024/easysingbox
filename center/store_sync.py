from .constants import *
from .validators import *


class SyncMixin:
    @staticmethod
    def _clean_date(value):
        if not isinstance(value, str) or not DATE_RE.fullmatch(value):
            raise APIError(400, "日期格式不正确")
        return value

    @staticmethod
    def _clean_activity_value(value):
        if not isinstance(value, str):
            return ""
        cleaned = "".join(c for c in value.strip() if ord(c) >= 32 and ord(c) != 127)
        return cleaned[:253]

    def _desired_users(self, db, node_id, offset):
        quotas = self._quota_values(db, offset=offset)
        rows = db.execute(
            """SELECT u.id,u.name,u.uuid,u.tuic_pass,u.ss2022_pass,u.snell_userkey
               FROM users u JOIN assignments a ON a.user_id=u.id
               WHERE a.node_id=? AND u.enabled=1
               ORDER BY u.id""",
            (node_id,),
        ).fetchall()
        users = []
        for r in rows:
            if quotas.get(r["id"], {}).get("quota_blocked"):
                continue
            users.append({
                "id": r["id"],
                "name": r["name"],
                "uuid": r["uuid"],
                "tuic_pass": r["tuic_pass"],
                "ss2022_pass": r["ss2022_pass"],
                "snell_userkey": r["snell_userkey"],
            })
        return users, digest(canonical(users))

    def sync(self, data, token):
        self._protocol(data)
        ident = node_id_valid(data.get("node_id"))
        applied = integer(data.get("applied_revision", 0), "已应用版本", 0)
        version = text_value(data.get("agent_version", "unknown"), "Agent 版本", 1, 64)
        running = boolean(data.get("service_running", False), "运行状态")
        last_error = error_text(data.get("last_error", ""), "节点错误")
        report_id = data.get("report_id", "")
        if not isinstance(report_id, str) or len(report_id) > 128:
            raise APIError(400, "上报标识格式不正确")
        traffic_delta = data.get("traffic_delta") or []
        domain_counts = data.get("domain_counts") or []
        source_counts = data.get("source_counts") or []
        if not isinstance(traffic_delta, list) or len(traffic_delta) > 5000:
            raise APIError(400, "流量上报列表格式不正确或过大")
        if not isinstance(domain_counts, list) or len(domain_counts) > 10000:
            raise APIError(400, "域名上报列表格式不正确或过大")
        if not isinstance(source_counts, list) or len(source_counts) > 5000:
            raise APIError(400, "来源 IP 上报列表格式不正确或过大")

        with self.transaction() as db:
            node = self._authenticated_node(db, ident, token)
            if "inbounds" in data and data["inbounds"] is not None:
                inbounds = self._clean_inbounds(data["inbounds"])
                db.execute("UPDATE nodes SET inbounds=? WHERE id=?", (canonical(inbounds), ident))

            if report_id and report_id != node["last_report_id"]:
                assigned = {r[0] for r in db.execute("SELECT user_id FROM assignments WHERE node_id=?", (ident,))}
                for item in traffic_delta:
                    if not isinstance(item, dict):
                        raise APIError(400, "流量增量格式错误")
                    uid = item.get("user_id", "")
                    if uid not in assigned:
                        continue
                    day = self._clean_date(item.get("date"))
                    up = integer(item.get("up", 0), "上传字节")
                    down = integer(item.get("down", 0), "下载字节")
                    if up or down:
                        db.execute(
                            """INSERT INTO traffic_daily(date,node_id,user_id,up,down) VALUES(?,?,?,?,?)
                               ON CONFLICT(date,node_id,user_id) DO UPDATE SET
                               up=traffic_daily.up+excluded.up,down=traffic_daily.down+excluded.down""",
                            (day, ident, uid, up, down),
                        )
                for kind, items in (("domain", domain_counts), ("source_ip", source_counts)):
                    for item in items:
                        if not isinstance(item, dict):
                            raise APIError(400, "行为计数格式错误")
                        uid = item.get("user_id", "")
                        if uid not in assigned:
                            continue
                        day = self._clean_date(item.get("date"))
                        val = self._clean_activity_value(item.get("value", ""))
                        cnt = integer(item.get("count", 0), "访问次数", 0, 10_000_000)
                        if val and cnt:
                            db.execute(
                                """INSERT INTO activity_daily(date,node_id,user_id,kind,value,count) VALUES(?,?,?,?,?,?)
                                   ON CONFLICT(date,node_id,user_id,kind,value) DO UPDATE SET
                                   count=activity_daily.count+excluded.count""",
                                (day, ident, uid, kind, val, cnt),
                            )
                db.execute("UPDATE nodes SET last_report_id=? WHERE id=?", (report_id, ident))

            offset = self._tz_offset(db)
            users, desired_hash = self._desired_users(db, ident, offset)
            revision = node["revision"]
            if desired_hash != node["desired_hash"]:
                revision = max(revision, 0) + 1
            db.execute(
                """UPDATE nodes SET last_seen=?,agent_version=?,applied_revision=?,service_running=?,
                   last_error=?,revision=?,desired_hash=? WHERE id=?""",
                (now(), version, applied, int(running), last_error, revision, desired_hash, ident),
            )
        return {
            "protocol": PROTOCOL,
            "node_id": ident,
            "revision": revision,
            "tz_offset": offset,
            "users": users,
        }
