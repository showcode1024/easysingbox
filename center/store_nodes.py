from .constants import *
from .validators import *


class NodesMixin:
    def create_node(self, name, actor):
        name = text_value(name, "服务器名称", 1, 80)
        ident = "n_" + uuid.uuid4().hex
        code = secrets.token_urlsafe(32)
        expires = now() + 600
        with self.transaction() as db:
            db.execute(
                "INSERT INTO nodes(id,name,status,join_hash,join_expires,created_at) VALUES(?,?,?,?,?,?)",
                (ident, name, "unjoined", digest(code), expires, now()),
            )
            self.audit(db, actor, "node.create", name)
        return {"node_id": ident, "join_code": code, "expires_at": expires, "name": name}

    def rename_node(self, ident, name, actor):
        node_id_valid(ident)
        name = text_value(name, "服务器名称", 1, 80)
        with self.transaction() as db:
            node = self._node(db, ident)
            changed = node["name"] != name
            if changed:
                db.execute("UPDATE nodes SET name=? WHERE id=?", (name, ident))
                self.audit(db, actor, "node.rename", node["name"] + " → " + name)
        return {"node_id": ident, "name": name, "changed": changed}

    def reissue_join(self, ident, actor):
        node_id_valid(ident)
        code = secrets.token_urlsafe(32)
        expires = now() + 600
        with self.transaction() as db:
            node = self._node(db, ident)
            if node["status"] == "deleted":
                raise APIError(409, "请先恢复归档服务器再生成接入码")
            db.execute("UPDATE nodes SET join_hash=?,join_expires=? WHERE id=?", (digest(code), expires, ident))
            self.audit(db, actor, "node.join-code", node["name"])
        return {"node_id": ident, "join_code": code, "expires_at": expires, "name": node["name"]}

    @staticmethod
    def _node(db, ident):
        node = db.execute("SELECT * FROM nodes WHERE id=?", (ident,)).fetchone()
        if not node:
            raise APIError(404, "服务器不存在")
        return node

    @staticmethod
    def _clean_inbounds(inbounds):
        if not isinstance(inbounds, list) or len(inbounds) > 2000:
            raise APIError(400, "入口清单格式不正确或过大")
        clean = []
        for value in inbounds:
            if not isinstance(value, dict):
                raise APIError(400, "入口清单格式不正确")
            proto = str(value.get("type", "")).split("-", 1)[0]
            if proto not in PROTOCOL_SPECS:
                continue
            item = {
                "name": text_value(value.get("name", "入口"), "入口名称", 1, 160),
                "tag": text_value(value.get("tag", "unknown"), "入口标签", 1, 160),
                "type": text_value(value.get("type", "unknown"), "入口类型", 1, 64),
                "port": integer(value.get("port"), "入口端口", 1, 65535),
            }
            if "server" in value:
                field = text_value(value["server"], "订阅 server", 0, 253)
                if any(c.isspace() or c in "/?#@\\" for c in field):
                    raise APIError(400, "订阅 server 格式不正确")
                item["server"] = field
            if proto == "ss2022":
                if "method" in value:
                    method = text_value(value["method"], "SS-2022 加密方式", 1, 64)
                    if method != SS2022_METHOD:
                        raise APIError(400, "不支持的 SS-2022 加密方式")
                    item["method"] = method
                if "server_key" in value:
                    item["server_key"] = valid_ss2022_pass(value["server_key"])
            elif proto == "snell":
                if "psk" in value:
                    item["psk"] = valid_snell_psk(value["psk"])
                if "version" in value:
                    item["version"] = integer(value["version"], "Snell 版本", 6, 6)
                if "mode" in value:
                    mode = text_value(value["mode"], "Snell 模式", 1, 32)
                    if mode not in SNELL_MODES:
                        raise APIError(400, "不支持的 Snell 模式")
                    item["mode"] = mode
            else:
                for key in ("sni", "public_key", "short_id"):
                    if key in value:
                        field = text_value(value[key], "订阅 " + key, 0, 253)
                        if any(c.isspace() or c in "/?#@\\" for c in field):
                            raise APIError(400, "订阅 " + key + " 格式不正确")
                        if key == "public_key" and field and not re.fullmatch(r"[A-Za-z0-9_-]{43}", field):
                            raise APIError(400, "Reality 公钥格式不正确")
                        if key == "short_id" and (len(field) % 2 or not re.fullmatch(r"[0-9a-fA-F]{0,16}", field)):
                            raise APIError(400, "Reality Short ID 格式不正确")
                        item[key] = field
                if "skip_cert_verify" in value:
                    item["skip_cert_verify"] = boolean(value["skip_cert_verify"], "跳过证书验证")
            clean.append(item)
        return clean

    @staticmethod
    def _protocol(data):
        if not isinstance(data, dict) or type(data.get("protocol")) is not int or data["protocol"] != PROTOCOL:
            raise APIError(400, "协议版本不兼容，请更新中控与 Agent")

    @staticmethod
    def _authenticated_node(db, ident, token):
        node_id_valid(ident)
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise APIError(401, "节点认证失败", "auth_invalid")
        node = db.execute("SELECT * FROM nodes WHERE id=?", (ident,)).fetchone()
        if not node or node["status"] != "active" or not hmac.compare_digest(node["token_hash"] or "", digest(token)):
            raise APIError(401, "节点凭据已失效", "auth_invalid")
        return node

    def join(self, data):
        self._protocol(data)
        code = text_value(data.get("join_code"), "接入码", 16, 256)
        hostname = text_value(data.get("hostname", "unknown"), "主机名", 1, 255)
        agent_version = text_value(data.get("agent_version", "unknown"), "Agent 版本", 1, 64)
        inbounds = self._clean_inbounds(data.get("inbounds", []))
        import_local = boolean(data.get("import_local_users", False), "导入本机用户")
        local_users = data.get("users", [])
        if import_local and (not isinstance(local_users, list) or len(local_users) > 2000):
            raise APIError(400, "用户清单格式不正确或过大")

        skipped = []
        imported_count = 0
        token = secrets.token_urlsafe(32)
        with self.transaction() as db:
            node = db.execute("SELECT * FROM nodes WHERE join_hash=?", (digest(code),)).fetchone()
            if not node or node["join_expires"] <= now() or node["status"] not in ("unjoined", "detached", "active"):
                raise APIError(403, "接入码不存在、已过期或已使用", "join_invalid")
            ident = node["id"]
            if import_local:
                for raw in local_users:
                    if not isinstance(raw, dict):
                        skipped.append("无效用户记录（已跳过）")
                        continue
                    raw_name = str(raw.get("name", ""))
                    try:
                        name = valid_name(raw.get("name"))
                        user_uuid = valid_uuid(raw.get("uuid"))
                        tuic_pass = valid_tuic(raw.get("tuic_pass"))
                        ss_pass = valid_ss2022_pass(raw.get("ss2022_pass")) if raw.get("ss2022_pass") else gen_ss2022_pass()
                        snell_key = valid_snell_userkey(raw.get("snell_userkey")) if raw.get("snell_userkey") else gen_snell_userkey()
                    except APIError:
                        skipped.append(f"{raw_name or '未知'}（凭据格式无效，已跳过）")
                        continue
                    existing = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
                    if existing:
                        if existing["uuid"] == user_uuid:
                            db.execute("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", (existing["id"], ident))
                            imported_count += 1
                        else:
                            skipped.append(f"{name}（用户名或凭据与中控冲突，已跳过）")
                        continue
                    conflict = db.execute(
                        "SELECT 1 FROM users WHERE uuid=? OR ss2022_pass=? OR snell_userkey=? LIMIT 1",
                        (user_uuid, ss_pass, snell_key),
                    ).fetchone()
                    if conflict:
                        skipped.append(f"{name}（用户名或凭据与中控冲突，已跳过）")
                        continue
                    uid = "u_" + uuid.uuid4().hex
                    ts = now()
                    db.execute(
                        """INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,quota_bytes,quota_period,
                           subscription_token,subscription_name,subscription_enabled,subscription_expires_at,created_at,updated_at)
                           VALUES(?,?,?,?,?,?,1,0,'monthly',?,'plzquick',1,0,?,?)""",
                        (uid, name, user_uuid, tuic_pass, ss_pass, snell_key, secrets.token_urlsafe(32), ts, ts),
                    )
                    db.execute("INSERT OR IGNORE INTO assignments(user_id,node_id) VALUES(?,?)", (uid, ident))
                    imported_count += 1
            revision = max(node["revision"], 1)
            db.execute(
                """UPDATE nodes SET status='active',token_hash=?,join_hash=NULL,join_expires=0,
                   hostname=?,agent_version=?,inbounds=?,revision=?,applied_revision=0,
                   desired_hash='',last_seen=?,last_error='' WHERE id=?""",
                (digest(token), hostname, agent_version, canonical(inbounds), revision, now(), ident),
            )
            offset = self._tz_offset(db)
            self.audit(db, ident, "node.join", f"{node['name']}：已接入，导入 {imported_count} 位用户，跳过 {len(skipped)} 位")
        return {
            "protocol": PROTOCOL,
            "node_id": ident,
            "node_name": node["name"],
            "node_token": token,
            "tz_offset": offset,
            "imported_count": imported_count,
            "skipped": skipped,
        }

    def revoke_node(self, ident, actor):
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            db.execute(
                """UPDATE nodes SET status='detached',token_hash=NULL,join_hash=NULL,join_expires=0,
                   applied_revision=0,last_error='',service_running=0 WHERE id=?""",
                (ident,),
            )
            self.audit(db, actor, "node.detach", node["name"] + "：已解绑，保留历史流量")
        return {"ok": True, "status": "detached"}

    def delete_node(self, ident, actor):
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            db.execute(
                """UPDATE nodes SET status='deleted',token_hash=NULL,join_hash=NULL,join_expires=0,
                   applied_revision=0,last_error='',service_running=0 WHERE id=?""",
                (ident,),
            )
            self.audit(db, actor, "node.delete", node["name"] + "：已归档，保留历史流量")
        return {"ok": True, "status": "deleted"}

    def restore_node(self, ident, actor):
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            if node["status"] != "deleted":
                raise APIError(409, "服务器未归档，无法恢复")
            db.execute("UPDATE nodes SET status='detached' WHERE id=?", (ident,))
            self.audit(db, actor, "node.restore", node["name"] + "：恢复为已解绑")
        return {"ok": True, "status": "detached"}
