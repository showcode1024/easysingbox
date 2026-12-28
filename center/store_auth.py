from .constants import *
from .validators import *

class AuthMixin:
    def initialize_admin(self, username, password, reset=False):
        username = text_value(username, "管理员名称", 1, 64)
        validate_admin_password(password)
        encoded = password_hash(password)
        with self.transaction() as db:
            exists = db.execute("SELECT 1 FROM admins WHERE username=?", (username,)).fetchone()
            if exists and not reset:
                raise APIError(409, "管理员已存在；更换密码请使用 --reset-admin")
            if not exists and reset:
                raise APIError(404, "管理员不存在")
            if exists:
                db.execute("UPDATE admins SET password_hash=? WHERE username=?", (encoded, username))
                db.execute("DELETE FROM sessions WHERE username=?", (username,))
            else:
                db.execute("INSERT INTO admins VALUES(?,?,?)", (username, encoded, now()))
            self.audit(db, "local", "admin.reset" if reset else "admin.create", username)

    def has_admin(self):
        with self.connect() as db:
            return bool(db.execute("SELECT 1 FROM admins LIMIT 1").fetchone())

    def login(self, username, password):
        with self.connect() as db:
            row = db.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
        # Spend the same KDF work for unknown names without revealing account existence.
        if row:
            good = password_matches(password, row[0])
        else:
            password_matches(password, f"pbkdf2_sha256${PASSWORD_ITERATIONS}$" + "0" * 32 + "$" + "0" * 64)
            good = False
        if not good:
            raise APIError(401, "账号或密码不正确")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.transaction() as db:
            current = db.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
            if not current or not hmac.compare_digest(current[0], row[0]):
                raise APIError(401, "密码刚刚发生变化，请重新登录")
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (now(),))
            # Retain at most ten current sessions for each administrator.
            db.execute("DELETE FROM sessions WHERE username=? AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE username=? ORDER BY created_at DESC LIMIT 9)", (username, username))
            db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (digest(token), username, csrf, now(), now() + SESSION_SECONDS))
            self.audit(db, username, "login", "网页登录")
        return token, {"username": username, "csrf": csrf, "version": VERSION}

    def session(self, token):
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise APIError(401, "请先登录")
        with self.connect() as db:
            row = db.execute("SELECT username,csrf,expires_at FROM sessions WHERE token_hash=?", (digest(token),)).fetchone()
        if not row or row["expires_at"] <= now():
            raise APIError(401, "登录已过期，请重新登录")
        return dict(row)

    def logout(self, token):
        with self.transaction() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(token),))

    def change_password(self, username, old_password, new_password):
        validate_admin_password(new_password)
        with self.connect() as db:
            row = db.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
        if not row or not password_matches(old_password, row[0]):
            raise APIError(403, "当前密码不正确")
        encoded = password_hash(new_password)
        with self.transaction() as db:
            # Compare-and-swap guards simultaneous password change requests.
            result = db.execute("UPDATE admins SET password_hash=? WHERE username=? AND password_hash=?", (encoded, username, row[0]))
            if not result.rowcount:
                raise APIError(409, "密码已被另一个操作修改，请重新登录")
            db.execute("DELETE FROM sessions WHERE username=?", (username,))
            self.audit(db, username, "admin.password", "修改密码并注销全部会话")
