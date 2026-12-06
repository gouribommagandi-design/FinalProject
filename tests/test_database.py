import database as db
import password_policy as pp

PW = "Str0ng!Pass#9"


def make(email, name="Test Person", pw=PW):
    return db.register_user(name, email, pw, pw)


def test_register_and_sign_in_with_email():
    assert make("alice.smith@acme.com", "Alice Smith")[0]
    assert db.authenticate("alice.smith@acme.com", PW)[0]
    assert db.authenticate("ALICE.SMITH@ACME.COM", PW)[0]          # case-insensitive
    assert not make("alice.smith@acme.com", "Alice Smith")[0]       # duplicate email


def test_validation_rules():
    assert not make("bob@acme.com", "Bob")[0]                       # needs first + last name
    assert not make("bob@acme", "Bob Jones")[0]                     # bad email
    assert not make("bob@mailinator.com", "Bob Jones")[0]           # disposable
    assert not db.register_user("Bob Jones", "bob@acme.com", PW, "different")[0]   # mismatch
    for weak in ["sh0rt!A", "alllowercase1!", "ALLUPPERCASE1!", "NoNumbers!!", "NoSpecial123", "Has Space1!a"]:
        assert not make("weak@acme.com", "Weak User", weak)[0], weak
    assert not db.create_user("x", "Bob Jones", "bob@acme.com", PW, role="root")[0]


def test_password_policy_checklist():
    checks = dict(pp.check_password("Abcdefg1!", "A B", "a@b.com"))
    assert checks["At least 8 characters"] and checks["A special character (! @ # $ % ...)"]
    assert pp.strength("Vx9#kLm2!qZr")[0] == 4 and pp.strength("abc")[0] <= 1
    assert pp.validate_name("B.Gouri")[0] and not pp.validate_name("Gouri")[0] and not pp.validate_name("R2 D2")[0]


def test_company_domain_restriction(monkeypatch):
    monkeypatch.setenv("COMPANY_EMAIL_DOMAINS", "acme.com")
    assert pp.validate_email("a.b@acme.com")[0] and not pp.validate_email("a.b@gmail.com")[0]


def test_bruteforce_throttle():
    make("carol.jones@acme.com", "Carol Jones")
    for _ in range(db.MAX_FAILED_LOGINS):
        assert db.authenticate("carol.jones@acme.com", "wrong")[0] is None
    user, msg = db.authenticate("carol.jones@acme.com", PW)
    assert user is None and "Too many" in msg


def test_five_blocks_lock_account_and_alert():
    make("dave.brown@acme.com", "Dave Brown")
    uid = db.authenticate("dave.brown@acme.com", PW)[0]["id"]
    res = {"decision": "BLOCK", "ml_score": 99.0, "rule_hits": ["instruction_override"], "reason": "x"}
    for _ in range(5):
        ev = db.log_prompt(uid, "attack", res)
    assert ev["locked_now"] and db.get_user(uid)["is_locked"]
    assert any(a["user_id"] == uid for a in db.list_alerts())
    assert db.authenticate("dave.brown@acme.com", PW)[0] is None
    db.unlock_user(uid)
    assert db.authenticate("dave.brown@acme.com", PW)[0]


def test_allow_and_review_do_not_count():
    make("erin.white@acme.com", "Erin White")
    uid = db.authenticate("erin.white@acme.com", PW)[0]["id"]
    for d in ("ALLOW", "REWRITE") * 5:
        db.log_prompt(uid, "q", {"decision": d, "ml_score": 1.0, "rule_hits": [], "reason": ""})
    assert db.get_user(uid)["blocked_count"] == 0
    assert len(db.list_user_prompts(uid, 8)) == 8


def test_default_admin_is_flagged_and_password_change_works(tmp_path, request):
    db.use_database(f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}")   # fresh DB: default admin untouched by other tests
    request.addfinalizer(db.use_database)                                  # switch back to the configured database afterwards
    with db.connect() as c:
        flagged = c.one("SELECT must_change_password AS m FROM users WHERE username='admin'")["m"]
    assert flagged == 1
    assert db.authenticate("admin", "ChangeMeAdmin123!")[0]                 # 'admin' still works
    assert db.authenticate("admin@company.local", "ChangeMeAdmin123!")[0]   # and so does the email
    db.create_user("ops@acme.com", "Ops Admin", "ops@acme.com", "Old!Passw0rd#1", role="admin")
    uid = db.authenticate("ops@acme.com", "Old!Passw0rd#1")[0]["id"]
    assert not db.change_password(uid, "wrong", "NewStrong!Pw#42")[0]
    assert not db.change_password(uid, "Old!Passw0rd#1", "weakpassword")[0]
    assert not db.change_password(uid, "Old!Passw0rd#1", "Old!Passw0rd#1")[0]
    assert db.change_password(uid, "Old!Passw0rd#1", "NewStrong!Pw#42")[0]
    assert db.authenticate("ops@acme.com", "Old!Passw0rd#1")[0] is None
    assert db.authenticate("ops@acme.com", "NewStrong!Pw#42")[0]


def test_sql_injection_in_login_is_harmless():
    assert db.authenticate("' OR '1'='1", "x")[0] is None


def test_rate_limit_counter():
    db.register_user("Rate Limit", "rate@acme.com", "Str0ng!Pass#9", "Str0ng!Pass#9")
    uid = db.authenticate("rate@acme.com", "Str0ng!Pass#9")[0]["id"]
    for _ in range(3):
        db.log_prompt(uid, "q", {"decision": "ALLOW", "ml_score": 1.0, "rule_hits": [], "reason": ""})
    assert db.count_recent_prompts(uid, 60) == 3
