import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.config import settings
from app.services.email_provider import get_email_provider


# In-memory storage fallback for zero-config offline dev & testing
_in_memory_otp_store: Dict[str, Dict[str, Any]] = {}


class OtpService:
    def __init__(self, db: Optional[AsyncIOMotorDatabase] = None):
        self.db = db
        self.provider = get_email_provider()

    @staticmethod
    def _compute_hash(otp_code: str, salt: str) -> str:
        key = (settings.SECRET_KEY + salt).encode("utf-8")
        return hmac.new(key, otp_code.encode("utf-8"), hashlib.sha256).hexdigest()

    async def _get_record(self, key: str) -> Optional[Dict[str, Any]]:
        if self.db is not None:
            try:
                record = await self.db.otp_tokens.find_one({"_id": key})
                if record:
                    return record
            except Exception:
                pass
        return _in_memory_otp_store.get(key)

    async def _save_record(self, key: str, data: Dict[str, Any]) -> None:
        _in_memory_otp_store[key] = data
        if self.db is not None:
            try:
                doc = {"_id": key, **data}
                await self.db.otp_tokens.replace_one({"_id": key}, doc, upsert=True)
            except Exception:
                pass

    async def _delete_record(self, key: str) -> None:
        _in_memory_otp_store.pop(key, None)
        if self.db is not None:
            try:
                await self.db.otp_tokens.delete_one({"_id": key})
            except Exception:
                pass

    async def request_otp(
        self,
        email: str,
        purpose: str = "login_2fa",
    ) -> Dict[str, Any]:
        normalized_email = email.strip().lower()
        store_key = f"{normalized_email}:{purpose}"
        now = datetime.now(timezone.utc)

        existing = await self._get_record(store_key)
        if existing and not existing.get("is_used", False):
            created_at = existing["created_at"]
            if isinstance(created_at, str):
                created_at = datetime.fromisoformat(created_at)
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)

            elapsed_seconds = (now - created_at).total_seconds()
            cooldown = settings.OTP_RESEND_COOLDOWN_SECONDS
            if elapsed_seconds < cooldown:
                wait_time = int(cooldown - elapsed_seconds)
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Resend cooldown active. Please wait {wait_time} seconds before requesting a new code.",
                )

        # Generate cryptographically secure 6-digit code
        otp_code = f"{secrets.randbelow(1000000):06d}"
        salt = secrets.token_hex(16)
        otp_hash = self._compute_hash(otp_code, salt)
        expiry_seconds = settings.OTP_EXPIRY_SECONDS
        expires_at = now + timedelta(seconds=expiry_seconds)

        record_data = {
            "email": normalized_email,
            "purpose": purpose,
            "otp_hash": otp_hash,
            "salt": salt,
            "attempts": 0,
            "max_attempts": settings.OTP_MAX_ATTEMPTS,
            "is_used": False,
            "created_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
        }
        await self._save_record(store_key, record_data)

        # Dispatch via configured provider
        dispatch_report = await self.provider.send_otp_email(
            to_email=normalized_email,
            otp_code=otp_code,
            expiry_seconds=expiry_seconds,
        )

        resp = {
            "message": "Security verification code dispatched.",
            "email": normalized_email,
            "expires_in": expiry_seconds,
            "resend_cooldown": settings.OTP_RESEND_COOLDOWN_SECONDS,
            "delivery_provider": dispatch_report.get("provider", "unknown"),
        }

        # Include simulated code ONLY in development mode when SMTP is unconfigured
        if dispatch_report.get("provider") == "dev_console" and settings.ENVIRONMENT == "development":
            resp["dev_code"] = otp_code

        return resp

    async def verify_otp(
        self,
        email: str,
        otp_code: str,
        purpose: str = "login_2fa",
    ) -> bool:
        normalized_email = email.strip().lower()
        store_key = f"{normalized_email}:{purpose}"
        now = datetime.now(timezone.utc)

        record = await self._get_record(store_key)
        if not record or record.get("is_used", False):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active verification code found for this email. Request a new code.",
            )

        expires_at = record["expires_at"]
        if isinstance(expires_at, str):
            expires_at = datetime.fromisoformat(expires_at)
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)

        if now > expires_at:
            await self._delete_record(store_key)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security code has expired. Request a new code to continue.",
            )

        # Track failed attempts
        attempts = record.get("attempts", 0) + 1
        record["attempts"] = attempts
        max_attempts = record.get("max_attempts", settings.OTP_MAX_ATTEMPTS)

        if attempts > max_attempts:
            await self._delete_record(store_key)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Maximum verification attempts exceeded. Code invalidated for security. Request a new code.",
            )

        # Salted hash check
        computed = self._compute_hash(otp_code.strip(), record["salt"])
        if not hmac.compare_digest(computed, record["otp_hash"]):
            await self._save_record(store_key, record)
            remaining = max(0, max_attempts - attempts)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid verification code. {remaining} attempt(s) remaining.",
            )

        # Single-use: Invalidate token immediately
        await self._delete_record(store_key)
        return True
