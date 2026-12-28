from .constants import *
from .validators import *

class NodesMixin:
    def create_node(self, name, actor):
        name = text_value(name, "服务器名称", 1, 80)
        ident = "n_" + uuid.uuid4().hex
        code = secrets.token_urlsafe(32)
        with self.transaction() as db:
            db.execute("INSERT INTO nodes(id,name,join_hash,join_expires,created_at) VALUES(?,?,?,?,?)", (ident, name, digest(code), now() + 600, now()))
            self.audit(db, actor, "node.create", name)
        return {"node_id": ident, "join_code": code, "expires_at": now() + 600, "name": name}

    def rename_node(self, ident, name, actor):
        node_id_valid(ident)
        name = text_value(name, "服务器名称", 1, 80)
        with self.transaction() as db:
            node = self._node(db, ident)
            changed = node["name"] != name
            if changed:
                db.execute("UPDATE nodes SET name=? WHERE id=?", (name, ident))
                self.audit(db, actor, "node.rename", node["name"] + " → " + name)
        # Display-only rename; no need to update the node's proxy configuration.
        return {"node_id": ident, "name": name, "changed": changed}

    def reissue_join(self, ident, actor):
        node_id_valid(ident)
        code = secrets.token_urlsafe(32)
        with self.transaction(notify=True) as db:
            node = self._node(db, ident)
            if node["status"] == "deleted" or (node["status"] == "created" and node["token_hash"]):
                raise APIError(409, "请先恢复归档或撤销未完成的接入")
            if node["status"] == "detached":
                db.execute("""UPDATE nodes SET status='created',applied_revision=0,last_seen=0,last_error='',
                              sample_error='',service_running=0,last_sample_at=0,pending_batches=0,
                              pending_bytes=0,batch_error='',rejected=0,inventory_error='',conflict='' WHERE id=?""", (ident,))
            db.execute("UPDATE nodes SET join_hash=?,join_expires=? WHERE id=?", (digest(code), now() + 600, ident))
            self.audit(db, actor, "node.join-code", node["name"])
        return {"node_id": ident, "join_code": code, "expires_at": now() + 600, "name": node["name"]}

    @staticmethod
    def _node(db, ident):
        node = db.execute("SELECT * FROM nodes WHERE id=?", (ident,)).fetchone()
        if not node:
            raise APIError(404, "服务器不存在")
        return node

    @staticmethod
    def _inventory(data):
        users = data.get("users", [])
        inbounds = data.get("inbounds", [])
        if not isinstance(users, list) or len(users) > 2000 or not isinstance(inbounds, list) or len(inbounds) > 2000:
            raise APIError(400, "接入清单格式不正确或过大")
        clean_users, seen_names, seen_uuid, seen_ss, seen_snell = [], set(), set(), set(), set()
        for value in users:
            if not isinstance(value, dict):
                raise APIError(400, "用户清单格式不正确")
            item = {"name": valid_name(value.get("name")), "uuid": valid_uuid(value.get("uuid")), "tuic_pass": valid_tuic(value.get("tuic_pass"))}
            if value.get("ss2022_pass"):
                item["ss2022_pass"] = valid_ss2022_pass(value.get("ss2022_pass"))
                if item["ss2022_pass"] in seen_ss:
                    raise APIError(400, "本机存在重复 SS-2022 密钥，无法接管")
                seen_ss.add(item["ss2022_pass"])
            if value.get("snell_userkey"):
                item["snell_userkey"] = valid_snell_userkey(value.get("snell_userkey"))
                if item["snell_userkey"] in seen_snell:
                    raise APIError(400, "本机存在重复 Snell UserKey，无法接管")
                seen_snell.add(item["snell_userkey"])
            if item["name"] in seen_names or item["uuid"] in seen_uuid:
                raise APIError(400, "本机存在重复用户名或 UUID，无法接管")
            seen_names.add(item["name"])
            seen_uuid.add(item["uuid"])
            clean_users.append(item)
        clean_inbounds = []
        for value in inbounds:
            if not isinstance(value, dict):
                raise APIError(400, "入口清单格式不正确")
            proto = str(value.get("type", "")).split("-", 1)[0]
            if proto not in ("vless", "tuic", "ss2022", "snell"):
                continue
            item = {"name": text_value(value.get("name", "入口"), "入口名称", 1, 160),
                    "tag": text_value(value.get("tag", "unknown"), "入口标签", 1, 160),
                    "type": text_value(value.get("type", "unknown"), "入口类型", 1, 64),
                    "port": integer(value.get("port"), "入口端口", 1, 65535)}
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
                    ver = integer(value["version"], "Snell 版本", 6, 6)
                    item["version"] = ver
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
            clean_inbounds.append(item)
        return {"users": clean_users, "inbounds": clean_inbounds}

    @staticmethod
    def _join_target(db, code):
        node = db.execute("SELECT * FROM nodes WHERE join_hash=?", (digest(code),)).fetchone()
        if not node or node["join_expires"] <= now():
            raise APIError(403, "接入码不存在、已过期或已使用", "join_invalid")
        return node

    @staticmethod
    def _adoptions(db, users, choices):
        """Resolve the complete set before writing any accounts or assignments."""
        if not isinstance(choices, dict):
            raise APIError(400, "接管选项无效")
        names, uuids = {}, {}
        for row in db.execute("SELECT id,name,uuid,tuic_pass,ss2022_pass,snell_userkey FROM users WHERE deleted=0"):
            names[row["name"]] = row
            uuids.setdefault(row["uuid"], []).append(row)
        result, conflicts, taken, used, used_ss, used_snell = [], [], set(), set(), set(), set()
        for local in users:
            old_name = local["name"]
            named = names.get(old_name)
            matches = uuids.get(local["uuid"], [])
            account = named or (matches[0] if len(matches) == 1 else None)
            ambiguous = any(account is None or u["id"] != account["id"] for u in matches)
            core_diff = bool(account and any(account[k] != local[k] for k in ("uuid", "tuic_pass")))
            ext_diff = bool(account and any(local.get(k) and account[k] != local[k] for k in ("ss2022_pass", "snell_userkey")))
            if ambiguous or core_diff or ext_diff:
                choice = choices.get(old_name, "")
                if choice == "center" and account:
                    pass
                elif isinstance(choice, str) and choice.startswith("rename:"):
                    name = valid_name(choice[7:])
                    if name in names:
                        raise APIError(409, f"用户名 {name} 已被使用", "user_conflict")
                    local, account = dict(local, name=name), None
                else:
                    reason = "用户名与 UUID 分属不同账户" if ambiguous else ("UUID 或 TUIC 密码不同" if core_diff else "SS-2022 或 Snell 凭据不同")
                    conflicts.append({"name": old_name, "center": account["name"] if account else "",
                                      "reason": reason})
                    continue
            selected = dict(account) if account else local
            if selected["uuid"] in used or selected["name"] in taken:
                raise APIError(409, f"{old_name} 与本节点其他授权用户重名或 UUID 相同，不能仅靠改名接管", "user_conflict")
            if selected.get("ss2022_pass") and selected["ss2022_pass"] in used_ss:
                raise APIError(409, f"{old_name} 与本节点其他授权用户 SS-2022 密钥相同，请先核实凭据", "user_conflict")
            if selected.get("snell_userkey") and selected["snell_userkey"] in used_snell:
                raise APIError(409, f"{old_name} 与本节点其他授权用户 Snell UserKey 相同，请先核实凭据", "user_conflict")
            used.add(selected["uuid"])
            taken.add(selected["name"])
            if selected.get("ss2022_pass"):
                used_ss.add(selected["ss2022_pass"])
            if selected.get("snell_userkey"):
                used_snell.add(selected["snell_userkey"])
            result.append((old_name, selected, bool(account)))
        return result, conflicts

    def preflight(self, data, origin=""):
        self._protocol(data)
        code = text_value(data.get("join_code"), "接入码", 16, 256)
        with self.read_transaction() as db:
            node = self._join_target(db, code)
            result = dict(protocol=PROTOCOL, node_id=node["id"], name=node["name"], status=node["status"])
            nonce = data.get("nonce")
            if nonce:
                message = (text_value(nonce, "随机标识", 16, 128) + "|" + origin + "|" + node["id"]).encode()
                if node["status"] == "active":
                    key = node["token_hash"]
                else:
                    prev_binding = data.get("previous_binding", "")
                    if not isinstance(prev_binding, str):
                        raise APIError(400, "原绑定标识格式不正确")
                    old = db.execute("SELECT token_hash FROM revoked_bindings WHERE node_id=? AND registration_id=?",
                                     (node["id"], prev_binding)).fetchone()
                    key = digest("rebind|" + old[0]) if old else None
                if key:
                    result["proof"] = hmac.new(key.encode(), message, hashlib.sha256).hexdigest()
            if "users" in data:
                if node["status"] != "created" or node["token_hash"]:
                    raise APIError(409, "节点已有绑定，此接入码仅用于改址")
                inventory = self._inventory(data)
                _, result["conflicts"] = self._adoptions(db, inventory["users"], data.get("choices", {}))
            return result

    def registration_result(self, data):
        self._protocol(data)
        rid = text_value(data.get("registration_id"), "注册标识", 8, 128)
        token = data.get("node_token")
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise APIError(400, "节点令牌格式不正确")
        with self.transaction(notify=False) as db:
            row = db.execute("SELECT * FROM nodes WHERE registration_id=?", (rid,)).fetchone()
            if not row:
                old = db.execute("SELECT * FROM revoked_bindings WHERE registration_id=? AND token_hash=?", (rid, digest(token))).fetchone()
                if old:
                    raise APIError(410, "绑定已撤销", "node_" + old["reason"], node_id=old["node_id"], registration_id=rid)
                if data.get("cancel") is True:
                    db.execute("INSERT OR IGNORE INTO canceled_registrations VALUES(?,?)", (rid, now()))
                return dict(protocol=PROTOCOL, registered=False)
            self._authenticated_node(db, row["id"], token)
            return dict(protocol=PROTOCOL, registered=True, node_id=row["id"], status="active",
                        imported=json.loads(row["inventory"]).get("imported", []))

    def confirm_revocation(self, data, token):
        self._protocol(data)
        rid = text_value(data.get("registration_id"), "注册标识", 8, 128)
        with self.transaction(notify=False) as db:
            updated = db.execute("UPDATE revoked_bindings SET confirmed_at=? WHERE node_id=? AND token_hash=? AND registration_id=?",
                                 (now(), node_id_valid(data.get("node_id")), digest(token), rid))
            if not updated.rowcount:
                raise APIError(401, "撤销记录不匹配", "auth_invalid")
        return {"protocol": PROTOCOL, "ok": True}

    def register(self, data):
        self._protocol(data)
        code = text_value(data.get("join_code"), "接入码", 16, 256)
        registration_id = text_value(data.get("registration_id"), "注册标识", 8, 128)
        token = data.get("node_token")
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise APIError(400, "节点令牌格式不正确")
        inventory = self._inventory(data)
        hostname = text_value(data.get("hostname", "unknown"), "主机名", 1, 255)
        agent_version = text_value(data.get("agent_version", "unknown"), "Agent 版本", 1, 64)
        choices = data.get("choices", {})
        if not isinstance(choices, dict):
            raise APIError(400, "接管选项无效")
        inventory["choices"] = choices
        registration_hash = digest(canonical({"users": sorted(inventory["users"], key=lambda u: u["name"]), "choices": inventory["choices"]}))
        token_hash = digest(token)
        with self.transaction(notify=True) as db:
            if db.execute("SELECT 1 FROM canceled_registrations WHERE registration_id=?", (registration_id,)).fetchone():
                raise APIError(409, "此注册请求已取消")
            old = db.execute("SELECT * FROM nodes WHERE registration_id=?", (registration_id,)).fetchone()
            if old:
                if data.get("node_id", old["id"]) != old["id"]:
                    raise APIError(409, "原接入目标不一致")
                if old["status"] not in ("created", "pending", "active") or not hmac.compare_digest(old["token_hash"] or "", token_hash):
                    raise APIError(403, "注册恢复失败，请在中控检查服务器状态")
                if not hmac.compare_digest(old["registration_hash"] or "", registration_hash):
                    raise APIError(409, "同一注册标识的清单发生变化，请恢复原始注册请求")
                if old["status"] == "pending":
                    return self._activate_node(db, old, "automatic-retry")
                return {"protocol": PROTOCOL, "node_id": old["id"], "status": "active",
                        "revision": old["revision"], "imported": json.loads(old["inventory"]).get("imported", [])}
            node = self._join_target(db, code)
            if node["status"] != "created" or node["token_hash"] or data.get("node_id", node["id"]) != node["id"]:
                raise APIError(409, "接入目标不匹配或已绑定")
            db.execute("UPDATE nodes SET status='pending',token_hash=?,join_hash=NULL,join_expires=0,registration_id=?,registration_hash=?,inventory=?,hostname=?,agent_version=?,last_seen=? WHERE id=?",
                       (token_hash, registration_id, registration_hash, canonical(inventory), hostname, agent_version, now(), node["id"]))
            self.audit(db, node["id"], "node.register", node["name"] + "：接入码验证通过")
            return self._activate_node(db, self._node(db, node["id"]), "automatic-registration")

    def _activate_node(self, db, node, actor):
        """Atomically adopt existing users as part of successful one-time registration."""
        if node["status"] == "active":
            return {"protocol": PROTOCOL, "node_id": node["id"], "status": "active", "revision": node["revision"]}
        if node["status"] != "pending":
            raise APIError(409, "服务器尚未注册或已停止接管")
        inventory = json.loads(node["inventory"])
        imported = []
        plan, conflicts = self._adoptions(db, inventory.get("users", []), inventory.get("choices", {}))
        if conflicts:
            raise APIError(409, "用户 " + conflicts[0]["name"] + " 的 " + conflicts[0]["reason"] + "，请确认接管选择",
                           "user_conflict", conflicts=conflicts)
        for old_name, original, existing in plan:
            uid = original["id"] if existing else "u_" + uuid.uuid4().hex
            name = original["name"]
            if not existing:
                ss_key = original.get("ss2022_pass") or gen_ss2022_pass()
                snell_key = original.get("snell_userkey") or gen_snell_userkey()
                while db.execute("SELECT 1 FROM users u JOIN assignments a ON a.user_id=u.id WHERE a.node_id=? AND a.active=1 AND u.ss2022_pass=?", (node["id"], ss_key)).fetchone():
                    ss_key = gen_ss2022_pass()
                while db.execute("SELECT 1 FROM users u JOIN assignments a ON a.user_id=u.id WHERE a.node_id=? AND a.active=1 AND u.snell_userkey=?", (node["id"], snell_key)).fetchone():
                    snell_key = gen_snell_userkey()
                db.execute("INSERT INTO users(id,name,uuid,tuic_pass,ss2022_pass,snell_userkey,enabled,deleted,origin_node,created_at,updated_at) VALUES(?,?,?,?,?,?,1,0,?,?,?)", (uid, name, original["uuid"], original["tuic_pass"], ss_key, snell_key, node["id"], now(), now()))
                db.execute("INSERT OR IGNORE INTO user_policies(user_id,subscription_token) VALUES(?,?)", (uid, secrets.token_urlsafe(32)))
            else:
                ss_key = original["ss2022_pass"]
                snell_key = original["snell_userkey"]
            collision = db.execute("SELECT u.name FROM users u JOIN assignments a ON a.user_id=u.id WHERE a.node_id=? AND a.active=1 AND (u.uuid=? OR u.ss2022_pass=? OR u.snell_userkey=?) AND u.id!=?",
                                   (node["id"], original["uuid"], ss_key, snell_key, uid)).fetchone()
            if collision:
                raise APIError(409, f"服务器上的 {collision['name']} 与 {name} 使用相同凭据，请先统一认证资料")
            db.execute("INSERT INTO assignments VALUES(?,?,1,?,?) ON CONFLICT(user_id,node_id) DO UPDATE SET active=1,last_active=excluded.last_active", (uid, node["id"], now(), now()))
            imported.append({"id": uid, "name": name, "old_name": old_name})
        # Do not retain imported proxy secrets in the temporary registration inventory.
        db.execute("UPDATE nodes SET status='created',revision=revision+1,approved_at=?,inventory=? WHERE id=?",
                   (now(), canonical({"inbounds": inventory.get("inbounds", []), "imported": imported}), node["id"]))
        self._refresh_quotas(db)
        self.audit(db, actor, "node.auto-adopt", f"{node['name']}：绑定 {len(imported)} 位用户，同名或相同 UUID 复用中控账户")
        return {"protocol": PROTOCOL, "node_id": node["id"], "status": "active", "revision": self._node(db, node["id"])["revision"], "imported": imported}

    def approve_node(self, ident, actor):
        """Legacy API for old browser versions; no manual approval is needed."""
        node_id_valid(ident)
        with self.transaction() as db:
            node = self._node(db, ident)
            return self._activate_node(db, node, actor)

    @staticmethod
    def _retire(db, node, status):
        ident = node["id"]
        if node["token_hash"]:
            db.execute("INSERT OR IGNORE INTO revoked_bindings(node_id,token_hash,registration_id,reason,revoked_at) VALUES(?,?,?,?,?)",
                       (ident, node["token_hash"], node["registration_id"], status, now()))
        db.execute("UPDATE assignments SET active=0 WHERE node_id=?", (ident,))
        db.execute("""UPDATE nodes SET status=?,token_hash=NULL,join_hash=NULL,join_expires=0,
                      registration_id=NULL,registration_hash=NULL WHERE id=?""", (status, ident))

    def _change_binding(self, ident, actor, status, restore=False):
        node_id_valid(ident)
        with self.transaction(notify=True) as db:
            node = self._node(db, ident)
            if restore != (node["status"] == "deleted"):
                raise APIError(409, "服务器状态已改变，请刷新后重试")
            self._retire(db, node, status)
            self.audit(db, actor, "node." + ("restore" if restore else status), node["name"] + "：保留历史和流量，旧授权已停用")
        return {"ok": True, "status": status}

    def revoke_node(self, ident, actor):
        return self._change_binding(ident, actor, "detached")

    def delete_node(self, ident, actor):
        return self._change_binding(ident, actor, "deleted")

    def restore_node(self, ident, actor):
        return self._change_binding(ident, actor, "detached", restore=True)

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
        if not node:
            raise APIError(404, "中控找不到节点，请检查地址与备份", "node_unknown")
        key = digest(token)
        if not hmac.compare_digest(node["token_hash"] or "", key):
            old = db.execute("SELECT * FROM revoked_bindings WHERE node_id=? AND token_hash=?", (ident, key)).fetchone()
            if old:
                raise APIError(410, "此绑定已撤销", "node_" + old["reason"], node_id=ident, registration_id=old["registration_id"])
            raise APIError(401, "节点凭据已失效", "auth_invalid")
        if node["status"] not in ("created", "active") or not node["revision"]:
            raise APIError(409, node["last_error"] or "请先核实接入状态", "user_conflict")
        return node

    def wait_for_changes(self, data, token, stop_event=None):
        self._protocol(data)
        ident = node_id_valid(data.get("node_id"))
        applied = integer(data.get("applied_revision", 0), "已应用版本", 0)
        timeout = integer(data.get("timeout", 20), "等待时间", 1, 25)
        deadline = time.monotonic() + timeout
        while True:
            if stop_event is not None and stop_event.is_set():
                return {"protocol": PROTOCOL, "changed": False, "revision": applied}
            with self.changes:
                seen_seq = self._change_seq
            with self.connect() as db:
                node = self._authenticated_node(db, ident, token)
                revision = node["revision"]
            if revision < applied:
                raise APIError(409, "节点配置版本领先于中控，请检查数据库恢复或重新绑定", "revision_conflict")
            if revision > applied:
                return {"protocol": PROTOCOL, "changed": True, "revision": revision}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"protocol": PROTOCOL, "changed": False, "revision": revision}
            with self.changes:
                if self._change_seq == seen_seq and (stop_event is None or not stop_event.is_set()):
                    self.changes.wait(remaining)
