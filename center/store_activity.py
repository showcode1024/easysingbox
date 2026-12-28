from .constants import *
from .validators import *

class ActivityMixin:
    def ingest_activity(self, data, token):
        self._protocol(data)
        ident = node_id_valid(data.get("node_id"))
        events = data.get("events", [])
        if not isinstance(events, list) or len(events) > 400:
            raise APIError(400, "行为记录批次过大")
        status = data.get("status", {})
        if not isinstance(status, dict):
            raise APIError(400, "行为采集状态不合法")
        pending = integer(status.get("pending", 0), "待上传行为", 0, 1000000)
        dropped = integer(status.get("dropped", 0), "丢弃行为", 0)
        gaps = integer(status.get("gaps", 0), "日志缺口", 0)
        collected = min(integer(status.get("collected_at", 0), "日志读取时间", 0, MAX_PLAUSIBLE_TS), now())
        error = error_text(status.get("error", ""), "日志采集错误")
        ack = []
        with self.transaction(notify=False) as db:
            node = self._authenticated_node(db, ident, token)
            if node["status"] != "active":
                raise APIError(409, "服务器尚未接入")
            detail_days, summary_days = self._activity_retention(db)
            for event in events:
                if not isinstance(event, dict):
                    raise APIError(400, "行为记录不合法")
                eid = event.get("id")
                if not isinstance(eid, str) or not re.fullmatch(r"[0-9a-f]{64}", eid):
                    raise APIError(400, "行为记录 ID 不合法")
                raw_ts = integer(event.get("ts"), "行为时间", 1577836800, MAX_PLAUSIBLE_TS)
                ts = min(raw_ts, now())
                kind = event.get("kind")
                if kind not in ("connection", "error", "gap"):
                    raise APIError(400, "行为类型不合法")
                uid = event.get("user_id") or None
                if uid:
                    user_id_valid(uid)
                    # Late reports must not recreate permanently deleted users or deadlock on unassigned users.
                    if not db.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
                        ack.append(eid)
                        continue
                    if not db.execute("SELECT 1 FROM assignments WHERE user_id=? AND node_id=?", (uid, ident)).fetchone():
                        ack.append(eid)
                        continue
                fields = [text_value(event.get(key, ""), key, 0, limit) for key, limit in
                          (("source_ip", 64), ("target", 512), ("network", 8), ("inbound", 100), ("message", 500))]
                port = integer(event.get("port", 0), "目标端口", 0, 65535)
                if fields[2] not in ("", "tcp", "udp"):
                    raise APIError(400, "传输协议不合法")
                payload_hash = digest(canonical([raw_ts, uid, kind, port, fields]))
                previous = db.execute("SELECT payload_hash FROM activity_receipts WHERE node_id=? AND event_id=?", (ident, eid)).fetchone()
                if previous:
                    if previous[0] != payload_hash:
                        raise APIError(409, "重复行为记录的内容不一致")
                elif ts >= now() - summary_days * 86400:
                    db.execute("INSERT INTO activity_receipts VALUES(?,?,?,?,?)", (ident, eid, uid, ts, payload_hash))
                    if ts >= now() - detail_days * 86400:
                        db.execute("INSERT INTO activity_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                                   (ident, eid, uid, ts, kind, fields[0], fields[1], port, fields[2], fields[3], fields[4], now()))
                    db.execute("""INSERT INTO activity_hourly VALUES(?,?,?,?,?,?,?)
                               ON CONFLICT(node_id,user_id,hour) DO UPDATE SET
                               connections=connections+excluded.connections,errors=errors+excluded.errors,
                               gaps=gaps+excluded.gaps,last_at=MAX(last_at,excluded.last_at)""",
                               (ident, uid or "", ts // 3600 * 3600, int(kind == "connection"), int(kind == "error"), int(kind == "gap"), ts))
                ack.append(eid)
            db.execute("""INSERT INTO activity_status VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET
                       received_at=excluded.received_at,collected_at=excluded.collected_at,pending=excluded.pending,
                       dropped=excluded.dropped,gaps=excluded.gaps,error=excluded.error,source=excluded.source""",
                       (ident, now(), collected, pending, dropped, gaps, error, "file"))
        return {"protocol": PROTOCOL, "ack": ack}

    @staticmethod
    def _activity_retention(db):
        values = dict(db.execute("SELECT key,value FROM settings WHERE key IN ('activity_detail_days','activity_summary_days')"))
        return int(values.get("activity_detail_days", 7)), int(values.get("activity_summary_days", 90))

    def activity(self, query):
        uid, nid, search = (query.get(key, [""])[0] for key in ("user_id", "node_id", "q"))
        if uid:
            user_id_valid(uid)
        if nid:
            node_id_valid(nid)
        search = text_value(search, "搜索目标", 0, 100)
        try:
            hours = integer(int(query.get("hours", ["24"])[0]), "时间范围", 1, 2160)
            page = integer(int(query.get("page", ["1"])[0]), "页码", 1, 1000000)
        except (ValueError, TypeError):
            raise APIError(400, "时间范围或页码不合法")
        with self.read_transaction() as db:
            detail_days, summary_days = self._activity_retention(db)
            hours = min(hours, summary_days * 24)
            since = now() // 3600 * 3600 - (hours - 1) * 3600
            detail_since = max(since, now() - detail_days * 86400)
            conditions, params = [], []
            for key, value in (("user_id", uid), ("node_id", nid)):
                if value:
                    conditions.append(key + "=?")
                    params.append(value)
            base = " AND ".join(conditions) or "1=1"
            hourly = [dict(row) for row in db.execute("SELECT hour,SUM(connections) connections,SUM(errors) errors,SUM(gaps) gaps,MAX(last_at) last_at FROM activity_hourly WHERE " + base + " AND hour>=? GROUP BY hour ORDER BY hour", (*params, since))]
            summary = {key: sum(row[key] for row in hourly) for key in ("connections", "errors", "gaps")}
            summary["last_at"] = max((row["last_at"] for row in hourly), default=0)
            where = base + " AND ts>=?"
            detail_params = [*params, detail_since]
            if search:
                where += " AND instr(lower(target),lower(?))>0"
                detail_params.append(search)
            total = db.execute("SELECT COUNT(*) FROM activity_events WHERE " + where, detail_params).fetchone()[0]
            page = min(page, max(1, (total + 49) // 50))
            events = [dict(row) for row in db.execute("SELECT * FROM activity_events WHERE " + where + " ORDER BY ts DESC,event_id DESC LIMIT 50 OFFSET ?", (*detail_params, (page - 1) * 50))]
            users = [dict(row) for row in db.execute("SELECT id,name FROM users ORDER BY name COLLATE NOCASE")]
            nodes = [dict(row) for row in db.execute("SELECT id,name FROM nodes ORDER BY name COLLATE NOCASE")]
            user_names, node_names = {x["id"]: x["name"] for x in users}, {x["id"]: x["name"] for x in nodes}
            for row in events:
                row.update(user_name=user_names.get(row["user_id"], "未归属"), node_name=node_names.get(row["node_id"], ""))
            rankings = {}
            for field, label in (("target", "targets"), ("source_ip", "sources")):
                rankings[label] = [dict(row) for row in db.execute("SELECT " + field + " name,COUNT(*) count FROM activity_events WHERE " + where + " AND kind='connection' AND " + field + "!='' GROUP BY " + field + " ORDER BY count DESC,name LIMIT 8", detail_params)]
            summary["source_ips"] = db.execute("SELECT COUNT(DISTINCT source_ip) FROM activity_events WHERE " + where + " AND kind='connection' AND source_ip!=''", detail_params).fetchone()[0]
            telemetry = [dict(row) for row in db.execute("SELECT n.id,n.name,s.received_at,s.collected_at,s.pending,s.dropped,s.gaps,s.error FROM nodes n LEFT JOIN activity_status s ON s.node_id=n.id WHERE n.status='active'" + (" AND n.id=?" if nid else "") + " ORDER BY n.name", (nid,) if nid else ())]
        return {"summary": summary, "hourly": hourly, "events": events, "users": users, "nodes": nodes,
                **rankings, "telemetry": telemetry, "page": page, "total": total, "page_size": 50,
                "since": since, "detail_since": detail_since, "detail_days": detail_days,
                "summary_days": summary_days, "hours": hours}
