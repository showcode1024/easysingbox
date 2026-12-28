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
        self.last_maintenance = 0.0
        self._local = threading.local()
        self._connections = []
        self._connections_lock = threading.Lock()
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            db.execute("INSERT OR IGNORE INTO settings VALUES('timezone_offset','480')")
            db.execute("INSERT OR IGNORE INTO settings VALUES('activity_retention_days',?)", (str(DEFAULT_ACTIVITY_RETENTION_DAYS),))
            db.execute("INSERT OR IGNORE INTO settings VALUES('clash_template',?)", (DEFAULT_CLASH_TEMPLATE,))
            db.execute("INSERT OR IGNORE INTO settings VALUES('node_name_template',?)", (DEFAULT_NODE_NAME_TEMPLATE,))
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
    def transaction(self):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def audit(db, actor, action, detail):
        db.execute(
            "INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
            (now(), str(actor)[:80], action, str(detail)[:1000]),
        )

    @staticmethod
    def _tz_offset(db):
        row = db.execute("SELECT value FROM settings WHERE key='timezone_offset'").fetchone()
        return int(row[0]) if row else 480

    @staticmethod
    def _today_str(offset):
        tz = dt.timezone(dt.timedelta(minutes=offset))
        return dt.datetime.now(tz).strftime("%Y-%m-%d")

    def maintain(self, force=False):
        if not force and time.monotonic() - self.last_maintenance < 600:
            return
        if not self.maintenance_lock.acquire(blocking=False):
            return
        try:
            with self.transaction() as db:
                offset = self._tz_offset(db)
                tz = dt.timezone(dt.timedelta(minutes=offset))
                today = dt.datetime.now(tz).date()
                traffic_cutoff = (today - dt.timedelta(days=TRAFFIC_RETENTION_DAYS)).isoformat()
                activity_days = self._activity_retention(db)
                activity_cutoff = (today - dt.timedelta(days=activity_days)).isoformat()
                db.execute("DELETE FROM sessions WHERE expires_at<=?", (now(),))
                db.execute("DELETE FROM traffic_daily WHERE date<?", (traffic_cutoff,))
                db.execute("DELETE FROM activity_daily WHERE date<?", (activity_cutoff,))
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
