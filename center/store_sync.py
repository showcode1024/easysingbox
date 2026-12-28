from .constants import *
from .validators import *

class SyncMixin:
    @staticmethod
    def _snapshot(db, ident, revision):
        rows = db.execute("SELECT u.id,u.name,u.uuid,u.tuic_pass,u.ss2022_pass,u.snell_userkey,u.enabled,COALESCE(p.quota_blocked,0) blocked FROM users u JOIN assignments a ON a.user_id=u.id LEFT JOIN user_policies p ON p.user_id=u.id WHERE a.node_id=? AND a.active=1 AND u.deleted=0 ORDER BY u.id", (ident,)).fetchall()
        users = [{"id": r["id"], "name": r["name"], "uuid": r["uuid"], "tuic_pass": r["tuic_pass"], "ss2022_pass": r["ss2022_pass"], "snell_userkey": r["snell_userkey"], "enabled": bool(r["enabled"] and not r["blocked"])} for r in rows]
        return {"node_id": ident, "revision": revision, "users": users}

    @staticmethod
    def _ingest_batch(db, ident, batch, owners, removed):
        if not isinstance(batch, dict):
            raise APIError(400, "流量批次格式错误")
        epoch = batch.get("epoch")
        if not isinstance(epoch, str) or not EPOCH_RE.fullmatch(epoch):
            raise APIError(400, "流量账本身份不合法")
        seq = integer(batch.get("seq"), "流量批次序号", 1)
        rows = batch.get("rows")
        if not isinstance(rows, list) or len(rows) > 12000:
            raise APIError(400, "流量批次记录不合法或过大")
        payload_hash = digest(canonical({"epoch": epoch, "seq": seq, "rows": rows}))
        existing = db.execute("SELECT payload_hash FROM batches WHERE node_id=? AND epoch=? AND seq=?", (ident, epoch, seq)).fetchone()
        if existing:
            if not hmac.compare_digest(existing[0], payload_hash):
                raise APIError(409, "重复批次的内容不一致，已拒绝覆盖")
            return False
        clean, sums = [], [0, 0]
        for item in rows:
            if not isinstance(item, dict):
                raise APIError(400, "流量行格式错误")
            uid = user_id_valid(item.get("user_id"))
            timestamp = min(integer(item.get("ts"), "流量采集时间", 1_577_836_800, MAX_PLAUSIBLE_TS), now())
            up, down = integer(item.get("up"), "上传字节"), integer(item.get("down"), "下载字节")
            if uid not in owners:
                if uid in removed:
                    continue
                raise APIError(409, "用户归属不明，已保留整批，请核对中控备份")
            sums[0] += up
            sums[1] += down
            if sums[0] > MAX_BYTES or sums[1] > MAX_BYTES:
                raise APIError(400, "流量批次超出整数范围")
            clean.append((uid, timestamp // 60 * 60, up, down))
        db.execute("INSERT INTO batches VALUES(?,?,?,?,?,?,?,?)", (ident, epoch, seq, payload_hash, now(), len(clean), sums[0], sums[1]))
        for uid, timestamp, up, down in clean:
            total = db.execute("SELECT up,down FROM totals WHERE node_id=? AND user_id=?", (ident, uid)).fetchone()
            if total and (total[0] + up > MAX_BYTES or total[1] + down > MAX_BYTES):
                raise APIError(400, "累计流量超出整数范围")
            db.execute("INSERT INTO totals VALUES(?,?,?,?) ON CONFLICT(node_id,user_id) DO UPDATE SET up=totals.up+excluded.up,down=totals.down+excluded.down", (ident, uid, up, down))
            if up or down:
                db.execute("INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT(node_id,user_id,ts) DO UPDATE SET up=usage.up+excluded.up,down=usage.down+excluded.down", (ident, uid, timestamp, up, down))
        return bool(sums[0] or sums[1])

    def resolve_conflict(self, ident, actor):
        with self.transaction(notify=True) as db:
            node = self._node(db, ident)
            if not node["conflict"] or not node["token_hash"]:
                raise APIError(409, "没有待确认的版本冲突")
            revision = max(node["revision"], node["applied_revision"]) + 1
            db.execute("UPDATE nodes SET revision=?,conflict='' WHERE id=?", (revision, ident))
            self.audit(db, actor, "node.resolve", f"{node['name']}：确认以中控为准，版本 {revision}")
        return {"ok": True, "revision": revision}

    def sync(self, data, token):
        self._protocol(data)
        ident = node_id_valid(data.get("node_id"))
        applied = integer(data.get("applied_revision", 0), "已应用版本", 0)
        batches = data.get("batches", [])
        if not isinstance(batches, list) or len(batches) > 16:
            raise APIError(400, "流量批次数量不正确")
        version = text_value(data.get("agent_version", "unknown"), "Agent 版本", 1, 64)
        apply_error = error_text(data.get("apply_error", ""), "应用错误")
        collector_error = error_text(data.get("collector_error", ""), "采集错误")
        last_sample = min(integer(data.get("last_sample_at", 0), "采集时间", 0, MAX_PLAUSIBLE_TS), now())
        pending = integer(data.get("pending_batches", 0), "待上传批次", 0, 10_000_000)
        running = boolean(data.get("service_running", False), "运行状态")
        ack = []
        added_traffic = False
        notify_needed = False
        quota_period = None
        with self.transaction(notify=False) as db:
            node = self._authenticated_node(db, ident, token)
            address_code = data.get("address_code")
            if address_code is not None and not isinstance(address_code, str):
                raise APIError(400, "改址接入码格式不正确")
            if address_code:
                if self._join_target(db, address_code)["id"] != ident or node["status"] != "active":
                    raise APIError(409, "改址接入码不匹配")
                db.execute("UPDATE nodes SET join_hash=NULL,join_expires=0 WHERE id=?", (ident,))
            if "inbounds" in data:
                inventory = self._inventory({"inbounds": data["inbounds"]})
                stored_inventory = json.loads(node["inventory"])
                if stored_inventory.get("inbounds") != inventory["inbounds"]:
                    stored_inventory["inbounds"] = inventory["inbounds"]
                    db.execute("UPDATE nodes SET inventory=? WHERE id=?", (canonical(stored_inventory), ident))
            fingerprint = data.get("managed_digest", "")
            if not isinstance(fingerprint, str):
                raise APIError(400, "托管用户摘要格式不正确")
            conflict = node["conflict"]
            if applied > node["revision"]:
                conflict = "节点版本领先中控，请核对备份时间和流量"
            elif applied and applied == node["revision"] and fingerprint:
                desired_hash = digest(canonical(self._snapshot(db, ident, applied)["users"]))
                if fingerprint != desired_hash:
                    conflict = "相同版本的托管用户摘要不同，请核实备份"
            if node["status"] == "created" and applied and not apply_error and not conflict:
                if not data.get("coordinator") or (fingerprint and running and last_sample and applied == node["revision"]):
                    db.execute("UPDATE nodes SET status='active' WHERE id=?", (ident,))
                    node = self._node(db, ident)
            owners, removed = set(), set()
            if batches:
                owners = {r[0] for r in db.execute("SELECT user_id FROM assignments WHERE node_id=?", (ident,))}
                removed = {r[0] for r in db.execute("SELECT user_id FROM removed_users WHERE node_id=?", (ident,))}
            rejected = []
            seen_batch_keys = set()
            for batch in batches:
                if not isinstance(batch, dict) or not isinstance(batch.get("epoch"), str) or not EPOCH_RE.fullmatch(batch["epoch"]):
                    raise APIError(400, "流量账本身份不合法")
                key = dict(epoch=batch["epoch"], seq=integer(batch.get("seq"), "批次序号", 1))
                batch_pair = (key["epoch"], key["seq"])
                if batch_pair in seen_batch_keys:
                    rejected.append(dict(key, reason="同一请求包含重复流量批次"))
                    continue
                seen_batch_keys.add(batch_pair)
                db.execute("SAVEPOINT incoming")
                try:
                    added_traffic |= self._ingest_batch(db, ident, batch, owners, removed)
                    ack.append(key)
                except APIError as exc:
                    db.execute("ROLLBACK TO incoming")
                    rejected.append(dict(key, reason=exc.message))
                finally:
                    db.execute("RELEASE incoming")
            pending_bytes = integer(data.get("pending_bytes", 0), "待传字节")
            accepted = {(k["epoch"], k["seq"]) for k in ack}
            sent_bytes = 0
            counted_keys = set()
            for b in batches:
                bp = (b["epoch"], b["seq"])
                if bp in accepted and bp not in counted_keys:
                    counted_keys.add(bp)
                    sent_bytes += len(canonical(b).encode())
            batch_error = rejected[0]["reason"] if rejected else error_text(data.get("batch_error", ""), "异常批次")
            count = integer(data.get("rejected", 0), "异常数量") + len(rejected)
            db.execute("UPDATE nodes SET pending_bytes=?,rejected=?,batch_error=?,inventory_error=?,conflict=? WHERE id=?",
                       (max(0, pending_bytes - sent_bytes), count, batch_error, error_text(data.get("inventory_error", ""), "入口"), conflict, ident))
            db.execute("UPDATE nodes SET applied_revision=?,last_seen=?,agent_version=?,last_error=?,sample_error=?,service_running=?,last_sample_at=?,pending_batches=? WHERE id=?",
                       (applied, now(), version, apply_error, collector_error, int(running), last_sample, max(0, pending - len(ack)), ident))
            offset, today, month = self._time_bounds(db)
            with self._quota_lock:
                last_period = self._last_quota_period
            if added_traffic or last_period != (offset, month):
                _, revision_bumped, quota_period = self._refresh_quotas_checked(db, (offset, today, month))
                if revision_bumped:
                    notify_needed = True
            node = self._node(db, ident)
            desired = self._snapshot(db, ident, node["revision"]) if not conflict and node["revision"] != applied else None
            result = {"protocol": PROTOCOL, "node_id": ident, "status": "active", "history_detach": True, "server_time": now(), "ack": ack, "desired": desired,
                      "address_confirmed": bool(address_code), "confirmed": node["status"] == "active", "revision": node["revision"], "rejected": rejected,
                      "conflict": conflict, "code": "revision_conflict" if conflict else ""}
        if quota_period is not None:
            with self._quota_lock:
                self._last_quota_period = quota_period
        if notify_needed:
            self._notify_changes()
        # ACK leaves this method only after the surrounding transaction committed.
        return result

    def detach(self, data, token):
        self._protocol(data)
        ident = node_id_valid(data.get("node_id"))
        with self.transaction(notify=True) as db:
            node = self._authenticated_node(db, ident, token)
            if data.get("registration_id", node["registration_id"]) != node["registration_id"]:
                raise APIError(409, "绑定不匹配")
            self._retire(db, node, "detached")
            self.audit(db, ident, "node.detach", node["name"] + "：主动解绑，保留历史")
        return {"ok": True, "protocol": PROTOCOL, "node_id": ident, "registration_id": node["registration_id"]}
