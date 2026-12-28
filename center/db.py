from .constants import *
from .validators import *

class DBMixin:
    def __init__(self, directory):
        if sqlite3.sqlite_version_info < (3, 24, 0):
            raise RuntimeError("需要 SQLite 3.24 或更新版本，请使用带有新版 sqlite3 的 Python")
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "center.db"
        self.maintenance_lock = threading.Lock()
        self.changes = threading.Condition()
        self._change_seq = 0
        self.last_maintenance = 0.0
        self._quota_lock = threading.Lock()
        self._last_quota_period = None
        self._local = threading.local()
        self._connections = []
        self._connections_lock = threading.Lock()
        # Refuse unknown versions before touching their schema. SQLite backup includes WAL.
        with self.connect() as db:
            existing = db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone()
            version = db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone() if existing else None
            if version and version[0] not in ("1", "2"):
                raise RuntimeError("数据库版本不兼容，请先备份并使用匹配版本程序")
            if existing and (not version or version[0] != "2"):
                fd, path = tempfile.mkstemp(prefix="before-migration-", suffix=".db", dir=self.directory)
                os.close(fd)
                with contextlib.closing(sqlite3.connect(path)) as backup:
                    db.backup(backup)
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            db.execute("INSERT OR IGNORE INTO settings VALUES('timezone_offset','480')")
            db.execute("INSERT OR IGNORE INTO settings VALUES('clash_template',?)", (DEFAULT_CLASH_TEMPLATE,))
            db.execute("UPDATE settings SET value=? WHERE key='clash_template' AND value=?", (DEFAULT_CLASH_TEMPLATE, DEFAULT_CLASH_TEMPLATE.replace("{{group_name}}", "{{subscription_name}}")))
            db.execute("INSERT OR IGNORE INTO settings VALUES('node_name_template',?)", (DEFAULT_NODE_NAME_TEMPLATE,))
            db.execute("INSERT OR IGNORE INTO settings VALUES('activity_detail_days','7')")
            db.execute("INSERT OR IGNORE INTO settings VALUES('activity_summary_days','90')")
            node_columns = {r[1] for r in db.execute("PRAGMA table_info(nodes)")}
            for col, definition in (("conflict", "TEXT NOT NULL DEFAULT ''"), ("batch_error", "TEXT NOT NULL DEFAULT ''"),
                                    ("rejected", "INTEGER NOT NULL DEFAULT 0"), ("pending_bytes", "INTEGER NOT NULL DEFAULT 0"),
                                    ("inventory_error", "TEXT NOT NULL DEFAULT ''")):
                if col not in node_columns:
                    db.execute(f"ALTER TABLE nodes ADD COLUMN {col} {definition}")
            columns = {r[1] for r in db.execute("PRAGMA table_info(user_policies)")}
            for column, definition in (("subscription_name", "TEXT NOT NULL DEFAULT 'plzquick'"),
                                       ("subscription_enabled", "INTEGER NOT NULL DEFAULT 1"),
                                       ("subscription_expires_at", "INTEGER NOT NULL DEFAULT 0")):
                if column not in columns:
                    db.execute(f"ALTER TABLE user_policies ADD COLUMN {column} {definition}")
            user_columns = {r[1] for r in db.execute("PRAGMA table_info(users)")}
            for column, definition in (("ss2022_pass", "TEXT NOT NULL DEFAULT ''"),
                                       ("snell_userkey", "TEXT NOT NULL DEFAULT ''")):
                if column not in user_columns:
                    db.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
            used_ss = {r[0] for r in db.execute("SELECT ss2022_pass FROM users WHERE ss2022_pass!=''")}
            used_snell = {r[0] for r in db.execute("SELECT snell_userkey FROM users WHERE snell_userkey!=''")}
            for row in db.execute("SELECT id,ss2022_pass,snell_userkey FROM users WHERE ss2022_pass='' OR snell_userkey=''").fetchall():
                ss_key = row["ss2022_pass"]
                if not ss_key:
                    ss_key = gen_ss2022_pass()
                    while ss_key in used_ss:
                        ss_key = gen_ss2022_pass()
                    used_ss.add(ss_key)
                snell_key = row["snell_userkey"]
                if not snell_key:
                    snell_key = gen_snell_userkey()
                    while snell_key in used_snell:
                        snell_key = gen_snell_userkey()
                    used_snell.add(snell_key)
                db.execute("UPDATE users SET ss2022_pass=?,snell_userkey=? WHERE id=?", (ss_key, snell_key, row["id"]))
            if not version or version[0] == "1":
                for old in db.execute("SELECT * FROM nodes WHERE status IN ('revoked','detached','deleted')").fetchall():
                    self._retire(db, old, "deleted" if old["status"] == "deleted" else "detached")
                for old in db.execute("SELECT * FROM nodes WHERE status='pending'").fetchall():
                    db.execute("SAVEPOINT legacy")
                    try:
                        self._activate_node(db, old, "system-upgrade")
                    except APIError as exc:
                        db.execute("ROLLBACK TO legacy")
                        db.execute("UPDATE nodes SET status='created',last_error=? WHERE id=?", (exc.message, old["id"]))
                    db.execute("RELEASE legacy")
                db.execute("UPDATE nodes SET status='created' WHERE status='active' AND applied_revision=0")
                db.execute("INSERT OR REPLACE INTO meta VALUES('schema_version','2')")
            self._refresh_quotas(db)
            db.execute("COMMIT")
        os.chmod(self.path, 0o600)

    def _get_conn(self):
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA synchronous=FULL")
            self._local.db = db
            with self._connections_lock:
                self._connections.append(db)
        return db

    def close_current_thread(self):
        db = getattr(self._local, "db", None)
        if db is not None:
            self._local.db = None
            with self._connections_lock:
                with contextlib.suppress(ValueError):
                    self._connections.remove(db)
            with contextlib.suppress(Exception):
                db.close()

    def close(self):
        with self._connections_lock:
            conns, self._connections = self._connections, []
        for db in conns:
            with contextlib.suppress(Exception):
                db.close()
        self._local = threading.local()

    @contextlib.contextmanager
    def connect(self):
        yield self._get_conn()

    def _notify_changes(self):
        with self.changes:
            self._change_seq += 1
            self.changes.notify_all()

    @contextlib.contextmanager
    def read_transaction(self):
        with self.connect() as db:
            db.execute("BEGIN DEFERRED")
            try:
                yield db
            finally:
                if db.in_transaction:
                    db.execute("ROLLBACK")

    @contextlib.contextmanager
    def transaction(self, notify=False):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
                if notify:
                    self._notify_changes()
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def audit(db, actor, action, detail):
        db.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)", (now(), str(actor)[:80], action, str(detail)[:1000]))

    def maintain(self, force=False):
        if not force and time.monotonic() - self.last_maintenance < 600:
            return
        if not self.maintenance_lock.acquire(blocking=False):
            return
        try:
            with self.transaction(notify=False) as db:
                db.execute("DELETE FROM sessions WHERE expires_at<=?", (now(),))
                db.execute("DELETE FROM usage WHERE rowid IN (SELECT rowid FROM usage WHERE ts<? LIMIT 25000)", (now() - DETAIL_RETENTION_DAYS * 86400,))
                detail, summary = self._activity_retention(db)
                for table, column, days in (("activity_events", "ts", detail), ("activity_receipts", "ts", summary), ("activity_hourly", "hour", summary)):
                    db.execute(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {column}<? LIMIT 25000)", (now() - days * 86400,))
                db.execute("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 10000)")
            self.last_maintenance = time.monotonic()
        finally:
            self.maintenance_lock.release()

    @contextlib.contextmanager
    def backup(self):
        handle, pathname = tempfile.mkstemp(prefix="center-backup-", suffix=".db", dir=self.directory)
        os.close(handle)
        try:
            with self.connect() as src:
                dest = sqlite3.connect(pathname)
                try:
                    src.backup(dest)
                    dest.execute("DELETE FROM sessions")
                    dest.commit()
                finally:
                    dest.close()
            yield Path(pathname)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(pathname)
