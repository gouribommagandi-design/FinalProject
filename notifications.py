import os, smtplib
from email.message import EmailMessage

def send_company_alert(subject, body):
    """
    Optional SMTP delivery. If SMTP settings are absent, the alert remains in SQLite
    for the admin dashboard. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD,
    ALERT_TO, and ALERT_FROM as environment variables to enable email.
    """
    host = os.getenv("SMTP_HOST")
    recipient = os.getenv("ALERT_TO")
    sender = os.getenv("ALERT_FROM")
    if not host or not recipient or not sender:
        return False, "SMTP not configured; alert is saved in the admin dashboard."
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(body)
    port = int(os.getenv("SMTP_PORT", "587"))
    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls()
            user = os.getenv("SMTP_USER")
            password = os.getenv("SMTP_PASSWORD")
            if user and password:
                server.login(user, password)
            server.send_message(msg)
        return True, "Company alert email sent."
    except Exception as exc:
        return False, f"Email delivery failed; alert remains in dashboard ({type(exc).__name__})."
