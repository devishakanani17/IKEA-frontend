import smtplib
from email.message import EmailMessage
from .config import settings

def send_otp_email(to_email: str, otp: str):
    if not settings.smtp_host or not settings.smtp_from:
        raise RuntimeError("SMTP is not configured; contact the ACMS administrator.")
    msg = EmailMessage()
    msg["Subject"] = "Shaily ACMS password reset code"
    msg["From"] = settings.smtp_from
    msg["To"] = to_email
    msg.set_content(
        f"Your Shaily ACMS password reset code is {otp}. "
        f"It expires in {settings.otp_ttl_minutes} minutes. "
        "If you did not request this, ignore this email."
    )
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
        if settings.smtp_starttls:
            server.starttls()
        if settings.smtp_username:
            server.login(settings.smtp_username, settings.smtp_password)
        server.send_message(msg)
