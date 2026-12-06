"""Account input rules: full name, company email, strong password.

check_password() returns a list of (requirement, passed) so the UI can show a live checklist.
All rules are enforced again on the server in database.create_user(), never only in the UI.
Set COMPANY_EMAIL_DOMAINS="acme.com,acme.co.in" to accept only your organisation's addresses.
"""
import os
import re

MIN_LEN, MAX_LEN = 8, 128
SPECIALS = r"""!@#$%^&*()_+\-=\[\]{};':"\\|,.<>/?`~"""
COMMON = {
    "password", "password1", "password123", "passw0rd", "p@ssw0rd", "p@ssword1", "qwerty", "qwerty123", "qwertyuiop",
    "letmein", "welcome", "welcome1", "welcome123", "admin", "admin123", "administrator", "changeme", "changemeadmin123!",
    "iloveyou", "abc123", "abcd1234", "monkey", "dragon", "football", "baseball", "master", "login", "111111", "123456",
    "12345678", "123456789", "1234567890", "000000", "india123", "company123", "test1234", "sunshine", "princess",
}
SEQUENCES = ["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "9876543210"]
DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "yopmail.com", "trashmail.com",
              "throwawaymail.com", "sharklasers.com", "getnada.com", "dispostable.com", "maildrop.cc"}
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$")
NAME_RE = re.compile(r"^[^\W\d_]+(?:[ .'\-][^\W\d_]+)*\.?$", re.UNICODE)


def check_password(pw, name="", email=""):
    """List of (requirement text, passed). Four simple rules (name/email args kept for compatibility)."""
    pw = pw or ""
    return [
        (f"At least {MIN_LEN} characters", len(pw) >= MIN_LEN),
        ("Upper and lower case letters", bool(re.search(r"[A-Z]", pw)) and bool(re.search(r"[a-z]", pw))),
        ("A number (0-9)", bool(re.search(r"\d", pw))),
        ("A special character (! @ # $ % ...)", bool(re.search("[" + SPECIALS + "]", pw))),
    ]


def password_errors(pw, name="", email=""):
    if len(pw or "") > MAX_LEN:
        return [f"Use at most {MAX_LEN} characters"]
    if re.search(r"\s", pw or ""):
        return ["No spaces"]
    return [req for req, ok in check_password(pw, name, email) if not ok]


def strength(pw, name="", email=""):
    """(score 0-4, label)."""
    if not pw:
        return 0, "Empty"
    passed = sum(ok for _, ok in check_password(pw))
    if passed < 4:
        return (1, "Weak") if passed <= 2 else (2, "Almost there")
    return (4, "Strong") if len(pw) >= 12 else (3, "Good")


def validate_name(name):
    name = " ".join((name or "").split())
    if not name:
        return False, "Enter your full name."
    if len(name) < 3 or len(name) > 60:
        return False, "Full name must be 3 to 60 characters."
    if not NAME_RE.match(name):
        return False, "Full name can only contain letters, spaces, dots, apostrophes and hyphens."
    if len([p for p in re.split(r"[ .]+", name) if p]) < 2:
        return False, "Enter your first and last name (for example: Priya Sharma)."
    return True, name


def validate_email(email):
    email = (email or "").strip().lower()
    if not email or len(email) > 254:
        return False, "Enter your company email address."
    m = EMAIL_RE.match(email)
    if not m or ".." in email or email.split("@")[0].startswith(".") or email.split("@")[0].endswith("."):
        return False, "Enter a valid email address, like name@company.com."
    domain = m.group(1)
    if len(domain.rsplit(".", 1)[-1]) < 2 or domain.startswith("-") or "-." in domain or ".-" in domain:
        return False, "Enter a valid email address, like name@company.com."
    if domain in DISPOSABLE:
        return False, "Disposable email addresses are not allowed. Use your company email."
    allowed = [d.strip().lower() for d in os.getenv("COMPANY_EMAIL_DOMAINS", "").split(",") if d.strip()]
    if allowed and domain not in allowed:
        return False, "Use your company email address (" + ", ".join("@" + d for d in allowed) + ")."
    return True, email
