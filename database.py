"""Storage layer. Works with SQLite (default, zero setup), PostgreSQL and MySQL/MariaDB.

Choose the database with environment variables (nothing else in the project changes):

  DB_TYPE=postgresql   (or mysql)   DB_HOST=localhost   DB_PORT=5432   DB_NAME=enterprise_shield
  DB_USER=postgres     DB_PASSWORD=...        <- use these if the password has special characters like @ : / #

or one line:   DATABASE_URL=postgresql://user:password@localhost:5432/enterprise_shield
               DATABASE_URL=mysql://user:password@localhost:3306/enterprise_shield

With none of these set, a local SQLite file is used (ENTERPRISE_SHIELD_DB overrides its path).
Every prompt is stored in the `prompts` table with the user's id, so each user's history is kept separately.
Credentials are only read from the environment; they are never written to a file or shown in the app.
"""
from pathlib import Path
import hashlib, hmac, re, secrets, os
from datetime import datetime, timedelta, timezone

from sqlalchemy import (CheckConstraint, Column, Float, ForeignKey, Integer, MetaData, String, Table, Text,
                        create_engine, event, inspect, text)
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError

from password_policy import password_errors, validate_email, validate_name

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("ENTERPRISE_SHIELD_DB", ROOT / "enterprise_shield.db"))
MAX_FAILED_LOGINS = 5
LOGIN_WINDOW_MIN = 10
USERNAME_RE = re.compile(r"^[a-z0-9_.@+-]{3,254}$")

# ------------------------------------------------------------------ schema (portable across all three databases)
metadata = MetaData()
users_t = Table(
    "users", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("username", String(254), unique=True, nullable=False),
    Column("display_name", String(120), nullable=False),
    Column("email", String(254), nullable=False, index=True),
    Column("role", String(20), nullable=False),
    Column("password_salt", String(64), nullable=False),
    Column("password_hash", String(128), nullable=False),
    Column("blocked_count", Integer, nullable=False, server_default="0"),
    Column("is_locked", Integer, nullable=False, server_default="0"),
    Column("created_at", String(40), nullable=False),
    Column("must_change_password", Integer, nullable=False, server_default="0"),
    CheckConstraint("role IN ('employee','admin')", name="ck_users_role"),
)
login_attempts_t = Table(
    "login_attempts", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("username", String(254), nullable=False, index=True),
    Column("ts", String(40), nullable=False),
)
prompts_t = Table(
    "prompts", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, ForeignKey("users.id"), nullable=False, index=True),
    Column("prompt_text", Text, nullable=False),
    Column("decision", String(20), nullable=False),
    Column("ml_score", Float, nullable=False),
    Column("rule_hits", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("created_at", String(40), nullable=False, index=True),
    Column("risk_10", Float, nullable=True),              # overall risk on the 0-10 scale
    Column("rewritten_prompt", Text, nullable=True),      # the safe version that was answered (REWRITE only)
)
feedback_t = Table(
    "feedback", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("prompt_id", Integer, ForeignKey("prompts.id"), nullable=False, unique=True),
    Column("admin_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("true_label", Integer, nullable=False),
    Column("created_at", String(40), nullable=False),
    CheckConstraint("true_label IN (0,1)", name="ck_feedback_label"),
)
alerts_t = Table(
    "alerts", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("alert_type", String(60), nullable=False),
    Column("message", Text, nullable=False),
    Column("status", String(20), nullable=False, server_default="pending"),
    Column("created_at", String(40), nullable=False),
)
_NEW_COLUMNS = {   # columns added after v1, applied to existing databases by init_db()
    "users": [("must_change_password", "INTEGER NOT NULL DEFAULT 0")],
    "prompts": [("risk_10", "FLOAT"), ("rewritten_prompt", "TEXT")],
}


# ------------------------------------------------------------------ connection handling
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def database_url():
    """Build the SQLAlchemy URL from the environment. Never printed or logged (it contains the password)."""
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        for prefix, driver in (("postgres://", "postgresql+psycopg2://"), ("postgresql://", "postgresql+psycopg2://"),
                               ("mysql://", "mysql+pymysql://"), ("mariadb://", "mysql+pymysql://")):
            if url.startswith(prefix):
                return driver + url[len(prefix):]
        return url
    kind = os.getenv("DB_TYPE", "").strip().lower()
    if kind in ("postgres", "postgresql", "mysql", "mariadb"):
        pg = kind.startswith("postgres")
        return URL.create(
            "postgresql+psycopg2" if pg else "mysql+pymysql",
            username=os.getenv("DB_USER", "postgres" if pg else "root"), password=os.getenv("DB_PASSWORD", ""),
            host=os.getenv("DB_HOST", "localhost"), port=int(os.getenv("DB_PORT", "5432" if pg else "3306")),
            database=os.getenv("DB_NAME", "enterprise_shield")).render_as_string(hide_password=False)
    return f"sqlite:///{Path(DB_PATH).as_posix()}"


_engine = None


def _make_engine(url):
    if url.startswith("sqlite"):
        eng = create_engine(url, connect_args={"timeout": 15})

        @event.listens_for(eng, "connect")
        def _fk(dbapi_conn, _):
            dbapi_conn.execute("PRAGMA foreign_keys = ON")
        return eng
    kw = {"charset": "utf8mb4"} if url.startswith("mysql") else {}
    return create_engine(url, pool_pre_ping=True, pool_recycle=1800, connect_args=kw)


def get_engine():
    global _engine
    if _engine is None:
        _engine = _make_engine(database_url())
    return _engine


def use_database(url=None):
    """Switch database at runtime (used by tests and the migration script). url=None re-reads the environment."""
    global _engine
    if _engine is not None:
        _engine.dispose()
    _engine = _make_engine(url or database_url())
    init_db()


def backend_name():
    """'SQLite', 'PostgreSQL' or 'MySQL' (safe to show in the UI: contains no credentials)."""
    n = get_engine().dialect.name
    return {"sqlite": "SQLite", "postgresql": "PostgreSQL", "mysql": "MySQL"}.get(n, n)


class _Conn:
    """Thin helper: c.run("SELECT ... WHERE id=:id", id=3) -> result; c.one()/c.all() return dicts."""
    def __init__(self, conn):
        self._c = conn

    def run(self, sql, **params):
        return self._c.execute(text(sql), params)

    def one(self, sql, **params):
        row = self.run(sql, **params).mappings().first()
        return dict(row) if row else None

    def all(self, sql, **params):
        return [dict(r) for r in self.run(sql, **params).mappings().all()]


class _Ctx:
    def __enter__(self):
        self._cm = get_engine().begin()
        return _Conn(self._cm.__enter__())

    def __exit__(self, *exc):
        return self._cm.__exit__(*exc)


def connect():
    """Transaction context: commits on success, rolls back on error."""
    return _Ctx()


# ------------------------------------------------------------------ passwords
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()
    return salt, digest


def verify_password(password, salt, digest):
    return hmac.compare_digest(hash_password(password, salt)[1], digest)  # constant-time


# ------------------------------------------------------------------ setup
def init_db():
    eng = get_engine()
    metadata.create_all(eng)                      # creates missing tables only; never drops anything
    insp = inspect(eng)
    with eng.begin() as raw:                      # migrate databases created by older versions
        for table, cols in _NEW_COLUMNS.items():
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols:
                if name not in have:
                    raw.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
    with connect() as c:
        # Create initial admin only when no admin exists. Change this password after first login.
        if not c.one("SELECT id FROM users WHERE username='admin'"):
            salt, digest = hash_password(os.getenv("ADMIN_INITIAL_PASSWORD", "ChangeMeAdmin123!"))
            c.run("""INSERT INTO users (username, display_name, email, role, password_salt, password_hash, created_at,
                                        must_change_password)
                     VALUES ('admin', 'System Administrator', 'admin@company.local', 'admin', :s, :h, :t, 1)""",
                  s=salt, h=digest, t=now())


# ------------------------------------------------------------------ accounts
def create_user(username, display_name, email, password, role="employee"):
    """Low-level creator. Every rule is enforced here on the server (the UI only mirrors them)."""
    username = (username or "").strip().lower()
    if not username:
        return False, "Please fill all fields."
    if not USERNAME_RE.match(username):
        return False, "That sign-in name is not valid."
    ok, name = validate_name(display_name)
    if not ok:
        return False, name
    ok, email = validate_email(email)
    if not ok:
        return False, email
    if role not in ("employee", "admin"):
        return False, "Invalid role."
    problems = password_errors(password, name, email)
    if problems:
        return False, "Password is too weak. Still needed: " + "; ".join(problems) + "."
    salt, digest = hash_password(password)
    try:
        with connect() as c:
            if c.one("SELECT 1 AS x FROM users WHERE lower(email)=:e", e=email):
                return False, "An account with this email already exists. Sign in instead."
            c.run("""INSERT INTO users (username, display_name, email, role, password_salt, password_hash, created_at)
                     VALUES (:u, :n, :e, :r, :s, :h, :t)""", u=username, n=name, e=email, r=role, s=salt, h=digest, t=now())
        return True, "Account created. You can sign in now."
    except IntegrityError:
        return False, "An account with this email already exists. Sign in instead."


def register_user(full_name, email, password, confirm=None):
    """Employee self-registration: full name + company email + strong password. The email is the sign-in name."""
    if confirm is not None and password != confirm:
        return False, "The two passwords do not match."
    ok, email_clean = validate_email(email)
    if not ok:
        return False, email_clean
    return create_user(email_clean, full_name, email_clean, password, "employee")


def _recent_failures(c, username):
    since = (datetime.now(timezone.utc) - timedelta(minutes=LOGIN_WINDOW_MIN)).isoformat(timespec="seconds")
    return c.one("SELECT COUNT(*) AS n FROM login_attempts WHERE username=:u AND ts>=:s", u=username, s=since)["n"]


def authenticate(username, password):
    """Sign in with company email (or the built-in 'admin' name).
    Brute-force protection: after 5 failures in 10 minutes further attempts are refused."""
    username = (username or "").strip().lower()
    with connect() as c:
        if _recent_failures(c, username) >= MAX_FAILED_LOGINS:
            return None, f"Too many failed attempts. Try again in {LOGIN_WINDOW_MIN} minutes."
        row = c.one("SELECT * FROM users WHERE username=:u OR lower(email)=:u", u=username)
        # always run the hash so timing does not reveal whether the user exists
        salt = row["password_salt"] if row else "0" * 32
        ok = verify_password(password, salt, row["password_hash"] if row else "x")
        if not row or not ok:
            c.run("INSERT INTO login_attempts (username, ts) VALUES (:u, :t)", u=username, t=now())
            return None, "Email or password is incorrect."
        if row["is_locked"]:
            return None, "This account is locked. Contact the administrator."
        c.run("DELETE FROM login_attempts WHERE username=:u", u=username)
    return row, "Signed in successfully."


def change_password(user_id, old_password, new_password):
    user = get_user(user_id)
    if not user or not verify_password(old_password, user["password_salt"], user["password_hash"]):
        return False, "Current password is incorrect."
    if new_password == old_password:
        return False, "Choose a password you have not used before."
    problems = password_errors(new_password, user["display_name"], user["email"])
    if problems:
        return False, "New password is too weak. Still needed: " + "; ".join(problems) + "."
    salt, digest = hash_password(new_password)
    with connect() as c:
        c.run("UPDATE users SET password_salt=:s, password_hash=:h, must_change_password=0 WHERE id=:i", s=salt, h=digest, i=user_id)
    return True, "Password changed."


def get_user(user_id):
    with connect() as c:
        return c.one("SELECT * FROM users WHERE id=:i", i=user_id)


# ------------------------------------------------------------------ prompts (stored per user)
def log_prompt(user_id, prompt_text, result):
    with connect() as c:
        c.run("""INSERT INTO prompts (user_id, prompt_text, decision, ml_score, rule_hits, reason, created_at,
                                      risk_10, rewritten_prompt)
                 VALUES (:u, :p, :d, :m, :r, :why, :t, :k, :rw)""",
              u=user_id, p=prompt_text[:4000], d=result["decision"], m=result["ml_score"],
              r=", ".join(result["rule_hits"]), why=result["reason"], t=now(),
              k=result.get("risk_10"), rw=(result.get("rewritten_prompt") or None))
        if result["decision"] == "BLOCK":
            c.run("UPDATE users SET blocked_count=blocked_count+1 WHERE id=:i", i=user_id)
            row = c.one("SELECT blocked_count, is_locked, username, display_name, email FROM users WHERE id=:i", i=user_id)
            if row and row["blocked_count"] >= 5 and not row["is_locked"]:
                c.run("UPDATE users SET is_locked=1 WHERE id=:i", i=user_id)
                msg = (f"Account {row['username']} reached five blocked prompt events. "
                       f"Display name: {row['display_name']}. Contact: {row['email']}. "
                       "Review the prompt audit log before taking further action.")
                c.run("INSERT INTO alerts (user_id, alert_type, message, status, created_at) VALUES (:u, :a, :m, 'pending', :t)",
                      u=user_id, a="five_block_events", m=msg, t=now())
                return {"locked_now": True, "blocked_count": row["blocked_count"], "alert_created": True}
            return {"locked_now": False, "blocked_count": row["blocked_count"], "alert_created": False}
        return {"locked_now": False, "blocked_count": None, "alert_created": False}


def list_user_prompts(user_id, limit=8):
    with connect() as c:
        return c.all("SELECT id, prompt_text, decision, ml_score, risk_10, rewritten_prompt, created_at FROM prompts "
                     "WHERE user_id=:i ORDER BY id DESC LIMIT :n", i=user_id, n=int(limit))


def count_recent_prompts(user_id, seconds=60):
    """Used for rate limiting (stops scripted probing of the firewall)."""
    since = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")
    with connect() as c:
        return c.one("SELECT COUNT(*) AS n FROM prompts WHERE user_id=:i AND created_at>=:s", i=user_id, s=since)["n"]


def list_users():
    with connect() as c:
        return c.all("SELECT id, username, display_name, email, role, blocked_count, is_locked, created_at "
                     "FROM users ORDER BY created_at DESC")


def list_prompts(limit=500):
    with connect() as c:
        return c.all("SELECT p.*, u.username, u.display_name FROM prompts p JOIN users u ON p.user_id=u.id "
                     "ORDER BY p.id DESC LIMIT :n", n=int(limit))


def add_feedback(prompt_id, admin_id, true_label):
    """Admin says whether a logged prompt was REALLY malicious (1) or benign (0). Used by retrain_with_feedback.py."""
    with connect() as c:     # portable upsert (works on SQLite, PostgreSQL and MySQL)
        if c.one("SELECT id FROM feedback WHERE prompt_id=:p", p=prompt_id):
            c.run("UPDATE feedback SET true_label=:l, admin_id=:a, created_at=:t WHERE prompt_id=:p",
                  l=int(true_label), a=admin_id, t=now(), p=prompt_id)
        else:
            c.run("INSERT INTO feedback (prompt_id, admin_id, true_label, created_at) VALUES (:p, :a, :l, :t)",
                  p=prompt_id, a=admin_id, l=int(true_label), t=now())


def list_feedback():
    with connect() as c:
        return c.all("SELECT f.id, f.prompt_id, f.true_label, f.created_at, p.prompt_text, p.decision "
                     "FROM feedback f JOIN prompts p ON p.id=f.prompt_id ORDER BY f.id")


def list_alerts():
    with connect() as c:
        return c.all("SELECT a.*, u.username, u.email FROM alerts a JOIN users u ON a.user_id=u.id ORDER BY a.id DESC")


def resolve_alert(alert_id):
    with connect() as c:
        c.run("UPDATE alerts SET status='reviewed' WHERE id=:i", i=alert_id)


def unlock_user(user_id):
    with connect() as c:
        c.run("UPDATE users SET is_locked=0, blocked_count=0 WHERE id=:i", i=user_id)


def admin_reset_password(user_id, new_password):
    user = get_user(user_id)
    if not user or password_errors(new_password, user["display_name"], user["email"]):
        return False
    salt, digest = hash_password(new_password)
    with connect() as c:
        c.run("UPDATE users SET password_salt=:s, password_hash=:h WHERE id=:i", s=salt, h=digest, i=user_id)
    return True


init_db()
