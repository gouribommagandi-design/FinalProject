"""Copy accounts and history from the old SQLite file into PostgreSQL / MySQL (run once).

  1. Set the DB_* variables (or DATABASE_URL) for the NEW database, as described in DATABASE_SETUP.md
  2. python migrate_sqlite_to_sql.py                      (uses enterprise_shield.db next to this file)
     python migrate_sqlite_to_sql.py path\\to\\old.db       (or give the path)
Users that already exist in the new database (same sign-in name, e.g. 'admin') are kept as they are.
The old file is only read, never changed.
"""
import sqlite3
import sys
from pathlib import Path

import database as db


def main(src):
    if db.backend_name() == "SQLite":
        sys.exit("Set DB_TYPE / DB_HOST / DB_USER / DB_PASSWORD (or DATABASE_URL) first: the target is still SQLite.")
    if not Path(src).exists():
        sys.exit(f"Old database not found: {src}")
    old = sqlite3.connect(f"file:{Path(src).as_posix()}?mode=ro", uri=True)
    old.row_factory = sqlite3.Row
    rows = lambda q: [dict(r) for r in old.execute(q)]
    uid, pid, n = {}, {}, {"users": 0, "prompts": 0, "feedback": 0, "alerts": 0}
    with db.connect() as c:
        for u in rows("SELECT * FROM users ORDER BY id"):
            have = c.one("SELECT id FROM users WHERE username=:u", u=u["username"])
            if have:
                uid[u["id"]] = have["id"]
                continue
            c.run("""INSERT INTO users (username, display_name, email, role, password_salt, password_hash, blocked_count,
                     is_locked, created_at, must_change_password)
                     VALUES (:username, :display_name, :email, :role, :password_salt, :password_hash, :blocked_count,
                     :is_locked, :created_at, :mcp)""", **{**u, "mcp": u.get("must_change_password", 0)})
            uid[u["id"]] = c.one("SELECT id FROM users WHERE username=:u", u=u["username"])["id"]
            n["users"] += 1
        for p in rows("SELECT * FROM prompts ORDER BY id"):
            if p["user_id"] not in uid:
                continue
            c.run("""INSERT INTO prompts (user_id, prompt_text, decision, ml_score, rule_hits, reason, created_at)
                     VALUES (:u, :prompt_text, :decision, :ml_score, :rule_hits, :reason, :created_at)""",
                  **{**p, "u": uid[p["user_id"]]})
            pid[p["id"]] = c.one("SELECT MAX(id) AS i FROM prompts WHERE user_id=:u", u=uid[p["user_id"]])["i"]
            n["prompts"] += 1
        for f in rows("SELECT * FROM feedback ORDER BY id"):
            if f["prompt_id"] in pid and f["admin_id"] in uid:
                c.run("INSERT INTO feedback (prompt_id, admin_id, true_label, created_at) VALUES (:p, :a, :l, :t)",
                      p=pid[f["prompt_id"]], a=uid[f["admin_id"]], l=f["true_label"], t=f["created_at"])
                n["feedback"] += 1
        for a in rows("SELECT * FROM alerts ORDER BY id"):
            if a["user_id"] in uid:
                c.run("INSERT INTO alerts (user_id, alert_type, message, status, created_at) VALUES (:u, :t, :m, :s, :c)",
                      u=uid[a["user_id"]], t=a["alert_type"], m=a["message"], s=a["status"], c=a["created_at"])
                n["alerts"] += 1
    print(f"Copied into {db.backend_name()}: {n}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else str(db.ROOT / "enterprise_shield.db"))
