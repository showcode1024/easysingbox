from .constants import *
from .validators import *

class SubscriptionsMixin:
    @staticmethod
    def _subscription_nodes(db, user, template=None, node_map=None):
        proxies, links, missing = [], [], []
        if template is None:
            stored = db.execute("SELECT value FROM settings WHERE key='node_name_template'").fetchone()
            template = stored[0] if stored else DEFAULT_NODE_NAME_TEMPLATE
        labels = set()
        if node_map is not None:
            nodes = node_map.get(user["id"], [])
        else:
            nodes = db.execute("SELECT n.id,n.name,n.inventory FROM nodes n JOIN assignments a ON a.node_id=n.id WHERE a.user_id=? AND a.active=1 AND n.status='active' ORDER BY n.name,n.id", (user["id"],))
        for node in nodes:
            inbounds = [i for i in json.loads(node["inventory"]).get("inbounds", []) if i["type"].split("-", 1)[0] in ("vless", "tuic", "ss2022", "snell")]
            if not inbounds:
                missing.append(node["name"])
            for index, inbound in enumerate(inbounds):
                kind = inbound["type"].split("-", 1)[0]
                server = inbound.get("server", "")
                if kind == "ss2022":
                    server_key = inbound.get("server_key", "")
                    method = inbound.get("method", SS2022_METHOD)
                    user_key = user["ss2022_pass"]
                    if not server or not server_key or not user_key:
                        missing.append(node["name"] + " / " + inbound["name"])
                        continue
                elif kind == "snell":
                    psk = inbound.get("psk", "")
                    mode = inbound.get("mode", "default")
                    user_key = user["snell_userkey"]
                    if not server or not psk or not user_key:
                        missing.append(node["name"] + " / " + inbound["name"])
                        continue
                else:
                    sni = inbound.get("sni", "")
                    if kind not in ("vless", "tuic") or not server or not sni or (kind == "vless" and not inbound.get("public_key")):
                        missing.append(node["name"] + " / " + inbound["name"])
                        continue
                fields = {"server": node["name"], "inbound": inbound["name"], "username": user["name"], "index": str(index + 1)}
                label = re.sub(r"\{\{(server|inbound|username|index)\}\}", lambda match: fields[match[1]], template)
                if label in labels:
                    label += f" · {node['id'][-6:]}-{index+1}"
                while label in labels:
                    label += "-2"
                labels.add(label)
                host = "[" + server + "]" if ":" in server and not server.startswith("[") else server
                if kind == "ss2022":
                    combined = server_key + ":" + user_key
                    proxy = {"name": label, "type": "ss", "server": server.strip("[]"), "port": inbound["port"], "cipher": method, "password": combined, "udp": True}
                    proxies.append(proxy)
                    links.append(f"ss://{method}:{urllib.parse.quote(combined, safe='')}@{host}:{inbound['port']}#{urllib.parse.quote(label, safe='')}")
                    continue
                if kind == "snell":
                    proxy = {"name": label, "type": "snell", "server": server.strip("[]"), "port": inbound["port"], "psk": psk, "userkey": user_key, "version": SNELL_VERSION, "mode": mode, "udp": True, "reuse": True}
                    query = {"version": SNELL_VERSION, "reuse": "true", "mode": mode, "userkey": user_key}
                    proxies.append(proxy)
                    links.append(f"snell://{urllib.parse.quote(psk, safe='')}@{host}:{inbound['port']}?{urllib.parse.urlencode(query, quote_via=urllib.parse.quote)}#{urllib.parse.quote(label, safe='')}")
                    continue
                proxy = {"name": label, "type": kind, "server": server.strip("[]"), "port": inbound["port"], "uuid": user["uuid"]}
                if kind == "vless":
                    proxy.update(network="tcp", udp=True, tls=True, flow="xtls-rprx-vision", servername=sni)
                    proxy["client-fingerprint"] = "chrome"
                    proxy["reality-opts"] = {"public-key": inbound["public_key"], "short-id": inbound.get("short_id", "")}
                    query = {"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality", "sni": sni,
                             "fp": "chrome", "pbk": inbound["public_key"], "sid": inbound.get("short_id", ""), "type": "tcp", "headerType": "none"}
                    authority = user["uuid"]
                else:
                    proxy.update(password=user["tuic_pass"], sni=sni, alpn=["h3"])
                    proxy["skip-cert-verify"] = inbound.get("skip_cert_verify", True)
                    proxy["congestion-controller"] = "bbr"
                    proxy["udp-relay-mode"] = "native"
                    query = {"congestion_control": "bbr", "alpn": "h3", "sni": sni,
                             "allow_insecure": "1" if proxy["skip-cert-verify"] else "0"}
                    authority = user["uuid"] + ":" + urllib.parse.quote(user["tuic_pass"], safe="")
                proxies.append(proxy)
                links.append(f"{kind}://{authority}@{host}:{inbound['port']}?{urllib.parse.urlencode(query, quote_via=urllib.parse.quote)}#{urllib.parse.quote(label, safe='')}")
        return proxies, links, missing

    def subscription_info(self, uid, actor=None, reset=False, data=None):
        user_id_valid(uid)
        if data is None and not reset:
            with self.read_transaction() as db:
                user = db.execute("SELECT * FROM users WHERE id=? AND deleted=0", (uid,)).fetchone()
                if not user:
                    raise APIError(404, "用户不存在或已删除")
                policy = db.execute("SELECT * FROM user_policies WHERE user_id=?", (uid,)).fetchone()
                if policy:
                    quota = self._quota_values(db, uid=uid)[uid]
                    return self._subscription_metadata(db, user, policy, quota)
        with self.transaction(notify=False) as db:
            user = db.execute("SELECT * FROM users WHERE id=? AND deleted=0", (uid,)).fetchone()
            if not user:
                raise APIError(404, "用户不存在或已删除")
            policy = self._policy(db, uid)
            if data is not None:
                if not isinstance(data, dict):
                    raise APIError(400, "订阅设置格式错误")
                title = text_value(data.get("subscription_name", policy["subscription_name"]), "订阅名称", 1, 80)
                enabled = boolean(data.get("subscription_enabled", bool(policy["subscription_enabled"])), "订阅启用状态")
                expires = integer(data.get("subscription_expires_at", policy["subscription_expires_at"]), "订阅到期时间", 0, 253402300799)
                db.execute("UPDATE user_policies SET subscription_name=?,subscription_enabled=?,subscription_expires_at=? WHERE user_id=?", (title, int(enabled), expires, uid))
                self.audit(db, actor, "user.subscription.update", user["name"] + "：更新订阅设置")
            if reset:
                db.execute("UPDATE user_policies SET subscription_token=? WHERE user_id=?", (secrets.token_urlsafe(32), uid))
                self.audit(db, actor, "user.subscription.reset", user["name"])
            policy = self._policy(db, uid)
            quota = self._quota_values(db, uid=uid)[uid]
            return self._subscription_metadata(db, user, policy, quota)

    def _subscription_metadata(self, db, user, policy, quota, template=None, node_map=None):
        proxies, links, missing = self._subscription_nodes(db, user, template=template, node_map=node_map)
        path = "/sub/" + policy["subscription_token"]
        return {"id": user["id"], "name": user["name"], "enabled": bool(user["enabled"]), **quota,
                "subscription_name": policy["subscription_name"], "subscription_enabled": bool(policy["subscription_enabled"]),
                "subscription_expires_at": policy["subscription_expires_at"],
                "subscription_expired": bool(policy["subscription_expires_at"] and policy["subscription_expires_at"] <= now()),
                "url": path, "clash": path + "/clash", "v2ray": path + "/v2ray", "nodes_count": len(proxies), "missing": missing}

    def list_subscriptions(self):
        with self.read_transaction() as db:
            missing = db.execute("SELECT u.id FROM users u LEFT JOIN user_policies p ON p.user_id=u.id WHERE u.deleted=0 AND p.user_id IS NULL").fetchall()
            if not missing:
                return {"subscriptions": self._build_subscriptions(db)}
        with self.transaction(notify=False) as db:
            for row in db.execute("SELECT u.id FROM users u LEFT JOIN user_policies p ON p.user_id=u.id WHERE u.deleted=0 AND p.user_id IS NULL").fetchall():
                self._policy(db, row["id"])
        with self.read_transaction() as db:
            return {"subscriptions": self._build_subscriptions(db)}

    def _build_subscriptions(self, db):
        users = db.execute("SELECT * FROM users WHERE deleted=0 ORDER BY name COLLATE NOCASE").fetchall()
        policies = {r["user_id"]: r for r in db.execute("SELECT p.* FROM user_policies p JOIN users u ON u.id=p.user_id WHERE u.deleted=0")}
        quotas = self._quota_values(db)
        stored = db.execute("SELECT value FROM settings WHERE key='node_name_template'").fetchone()
        template = stored[0] if stored else DEFAULT_NODE_NAME_TEMPLATE
        node_map = {}
        for row in db.execute("SELECT a.user_id,n.id,n.name,n.inventory FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.active=1 AND n.status='active' ORDER BY n.name,n.id"):
            node_map.setdefault(row["user_id"], []).append(row)
        return [self._subscription_metadata(db, user, policies[user["id"]], quotas[user["id"]], template=template, node_map=node_map) for user in users if user["id"] in policies]

    @staticmethod
    def subscription_format(kind=None, user_agent="", accept=""):
        if kind is not None and kind not in ("auto", "clash", "v2ray"):
            raise APIError(400, "订阅格式必须为 auto、clash 或 v2ray")
        if kind in ("clash", "v2ray"):
            return kind
        agent = user_agent.lower()
        if "v2ray" in agent:
            return "v2ray"
        if any(name in agent for name in ("clash", "mihomo", "stash")):
            return "clash"
        for item in accept.lower().split(","):
            parts = [part.strip() for part in item.split(";")]
            if parts[0] in ("text/yaml", "application/yaml", "application/x-yaml"):
                try:
                    quality = next((float(part[2:]) for part in parts[1:] if part.startswith("q=")), 1)
                except ValueError:
                    quality = 0
                if quality > 0:
                    return "clash"
        return "v2ray"

    def subscription(self, token, kind=None, user_agent="", accept=""):
        kind = self.subscription_format(kind, user_agent, accept)
        with self.read_transaction() as db:
            user = db.execute("SELECT u.* FROM users u JOIN user_policies p ON p.user_id=u.id WHERE p.subscription_token=? AND u.deleted=0", (token,)).fetchone()
            if not user:
                raise APIError(404, "订阅不存在")
            policy = self._policy_readonly(db, user["id"])
            if not policy["subscription_enabled"]:
                raise APIError(403, "订阅已停用")
            if policy["subscription_expires_at"] and policy["subscription_expires_at"] <= now():
                raise APIError(403, "订阅已过期")
            quota = self._quota_values(db, uid=user["id"])[user["id"]]
            if not user["enabled"] or quota["quota_blocked"]:
                raise APIError(403, "用户已停用" if not user["enabled"] else "流量额度已用尽")
            proxies, links, missing = self._subscription_nodes(db, user)
            if not proxies:
                raise APIError(409, "没有可导出的节点，请授权服务器，并更新节点端脚本后同步订阅信息")
            if kind == "clash":
                # JSON flow mappings are valid YAML 1.2; quote names and secrets exactly.
                group_name, number = "PROXY", 2
                proxy_names = {p["name"] for p in proxies}
                while group_name in proxy_names:
                    group_name = "PROXY" + str(number)
                    number += 1
                group = {"name": group_name, "type": "select", "proxies": [p["name"] for p in proxies]}
                replacements = {"proxies": "\n".join("  - " + json.dumps(p, ensure_ascii=False) for p in proxies),
                                "proxy_names": json.dumps(group["proxies"], ensure_ascii=False),
                                "subscription_name": json.dumps(policy["subscription_name"], ensure_ascii=False),
                                "group_name": json.dumps(group_name),
                                "proxy_groups": "  - " + json.dumps(group, ensure_ascii=False),
                                "rules": "  - " + json.dumps("MATCH," + group_name)}
                template = db.execute("SELECT value FROM settings WHERE key='clash_template'").fetchone()[0]
                body = re.sub(r"\{\{(proxies|proxy_names|subscription_name|group_name|proxy_groups|rules)\}\}", lambda match: replacements[match[1]], template).rstrip() + "\n"
                content_type, suffix = "text/yaml; charset=utf-8", "yaml"
            else:
                body = base64.b64encode(("\n".join(links) + "\n").encode("utf-8")).decode("ascii")
                content_type, suffix = "text/plain; charset=utf-8", "txt"
            userinfo = f"upload={quota['quota_up']}; download={quota['quota_down']}"
            if quota["quota_bytes"]:
                userinfo += f"; total={quota['quota_bytes']}"
            if policy["subscription_expires_at"]:
                userinfo += f"; expire={policy['subscription_expires_at']}"
            headers = {"Subscription-Userinfo": userinfo,
                       "Profile-Title": "base64:" + base64.b64encode(policy["subscription_name"].encode("utf-8")).decode("ascii"),
                       "Vary": "User-Agent, Accept",
                       "profile-update-interval": "6", "Content-Disposition": "attachment; filename=\"subscription." + suffix + "\"; filename*=UTF-8''" + urllib.parse.quote(policy["subscription_name"] + "." + suffix, safe="")}
            return body.encode("utf-8"), content_type, headers
