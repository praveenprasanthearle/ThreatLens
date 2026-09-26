import asyncio
import logging
import smtplib
from abc import ABC, abstractmethod
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict

from app.core.config import settings

logger = logging.getLogger("threatlens.email")


class EmailProvider(ABC):
    @abstractmethod
    async def send_otp_email(self, to_email: str, otp_code: str, expiry_seconds: int) -> Dict[str, Any]:
        """Dispatch a single-use OTP security code."""
        pass


class SmtpEmailProvider(EmailProvider):
    def __init__(
        self,
        host: str = settings.SMTP_HOST,
        port: int = settings.SMTP_PORT,
        username: str = settings.SMTP_USERNAME,
        password: str = settings.SMTP_PASSWORD,
        from_email: str = settings.SMTP_FROM_EMAIL,
        use_tls: bool = settings.SMTP_TLS,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.from_email = from_email
        self.use_tls = use_tls

    def _send_sync(self, to_email: str, otp_code: str, expiry_seconds: int) -> Dict[str, Any]:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"ThreatLens SOC — One-Time Security Code [{otp_code}]"
        msg["From"] = self.from_email
        msg["To"] = to_email

        exp_min = max(1, expiry_seconds // 60)
        plain_text = (
            f"ThreatLens SOC Security Verification\n\n"
            f"Your one-time authorization code is: {otp_code}\n\n"
            f"This single-use code expires in {exp_min} minutes ({expiry_seconds} seconds).\n"
            f"If you did not initiate this analyst login, alert your SOC administrator immediately.\n"
        )

        html_text = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f4f6f8; padding: 24px;">
  <div style="max-width: 520px; margin: 0 auto; background: #ffffff; border-radius: 12px; border: 1px solid #e2e8f0; padding: 32px; box-shadow: 0 4px 12px rgba(0,0,0,0.05);">
    <div style="display: flex; align-items: center; margin-bottom: 20px;">
      <h2 style="color: #0f172a; margin: 0; font-size: 20px; letter-spacing: 0.5px;">THREATLENS <span style="color: #c59b27; font-size: 14px;">SOC WORKBENCH</span></h2>
    </div>
    <p style="color: #475569; font-size: 14px; margin-bottom: 24px;">An analyst sign-in or verification request was initiated for your identity.</p>
    <div style="background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 8px; padding: 18px; text-align: center; margin-bottom: 24px;">
      <div style="font-size: 12px; font-weight: 700; color: #64748b; letter-spacing: 1.5px; margin-bottom: 8px;">SECURITY VERIFICATION CODE</div>
      <div style="font-family: 'Courier New', Courier, monospace; font-size: 34px; font-weight: 800; letter-spacing: 8px; color: #0f172a;">{otp_code}</div>
    </div>
    <p style="color: #64748b; font-size: 12px; line-height: 1.6;">
      • Valid for: <strong>{exp_min} minutes</strong> ({expiry_seconds}s)<br>
      • Single-use only — invalidated immediately upon verification.<br>
      • If you did not request this code, contact SecOps immediately.
    </p>
  </div>
</body>
</html>"""

        msg.attach(MIMEText(plain_text, "plain"))
        msg.attach(MIMEText(html_text, "html"))

        with smtplib.SMTP(self.host, self.port, timeout=15) as server:
            if self.use_tls:
                server.starttls()
            if self.username and self.password:
                server.login(self.username, self.password)
            server.sendmail(self.from_email, [to_email], msg.as_string())

        return {
            "delivery_status": "sent",
            "provider": "smtp",
            "recipient": to_email,
        }

    async def send_otp_email(self, to_email: str, otp_code: str, expiry_seconds: int) -> Dict[str, Any]:
        try:
            return await asyncio.to_thread(self._send_sync, to_email, otp_code, expiry_seconds)
        except Exception as e:
            logger.error(f"Failed to dispatch OTP email via SMTP to {to_email}: {e}")
            raise RuntimeError(f"SMTP delivery failed: {str(e)}")


class DevConsoleEmailProvider(EmailProvider):
    """
    Transparent development provider when SMTP is not configured.
    Explicitly logs that dispatch was simulated, preventing misleading UI claims.
    """
    async def send_otp_email(self, to_email: str, otp_code: str, expiry_seconds: int) -> Dict[str, Any]:
        logger.warning(
            f"[DEV_EMAIL_PROVIDER] SMTP not configured. Simulated OTP for {to_email}: "
            f"[{otp_code}] (Valid for {expiry_seconds}s). Set SMTP_HOST in .env for production."
        )
        print(
            f"\n>>> [THREATLENS DEV EMAIL PROVIDER] <<<\n"
            f"  Recipient: {to_email}\n"
            f"  Security Code (OTP): {otp_code}\n"
            f"  Expires in: {expiry_seconds}s\n"
            f"  Status: SIMULATED (Configure SMTP_HOST for live email)\n"
            f">>> ----------------------------- <<<\n",
            flush=True,
        )
        return {
            "delivery_status": "simulated",
            "provider": "dev_console",
            "recipient": to_email,
            "dev_code": otp_code,
        }


def get_email_provider() -> EmailProvider:
    if settings.SMTP_HOST and settings.SMTP_HOST.strip():
        return SmtpEmailProvider()
    return DevConsoleEmailProvider()
