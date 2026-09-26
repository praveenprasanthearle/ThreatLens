from datetime import datetime, timezone
from typing import Optional
from fastapi import HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
    decode_token,
)
from app.models.user import UserModel
from app.models.audit_log import AuditLogModel
from app.schemas.auth import UserRegisterRequest, UserLoginRequest, TokenResponse
from app.schemas.user import UserResponse
from app.repositories.user_repository import UserRepository


class AuthService:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.db = db
        self.user_repo = UserRepository(db)

    async def register(self, req: UserRegisterRequest, ip_address: Optional[str] = None) -> TokenResponse:
        existing = await self.user_repo.get_by_email(req.email)
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="A user with this email address is already registered.",
            )

        hashed_password = get_password_hash(req.password)
        new_user = UserModel(
            email=req.email,
            full_name=req.full_name,
            hashed_password=hashed_password,
            role=req.role,
        )
        created_user = await self.user_repo.create(new_user)

        # Audit log
        audit = AuditLogModel(
            user_id=created_user.id,
            action="USER_REGISTRATION",
            ip_address=ip_address,
            details={"email": created_user.email},
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        access_token = create_access_token(subject=created_user.id)
        refresh_token = create_refresh_token(subject=created_user.id)

        user_resp = UserResponse(
            id=created_user.id,
            email=created_user.email,
            full_name=created_user.full_name,
            role=created_user.role,
            is_active=created_user.is_active,
            created_at=created_user.created_at,
            last_login=created_user.last_login,
        )

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=user_resp,
        )

    async def login(self, req: UserLoginRequest, ip_address: Optional[str] = None) -> TokenResponse:
        user = await self.user_repo.get_by_email(req.email)
        if not user or not verify_password(req.password, user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This analyst account has been deactivated.",
            )

        await self.user_repo.update_last_login(user.id)

        # Audit log
        audit = AuditLogModel(
            user_id=user.id,
            action="USER_LOGIN",
            ip_address=ip_address,
            details={"email": user.email},
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        access_token = create_access_token(subject=user.id)
        refresh_token = create_refresh_token(subject=user.id)

        user_resp = UserResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
            last_login=datetime.now(timezone.utc),
        )

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=user_resp,
        )

    async def refresh_token(self, refresh_token_str: str) -> TokenResponse:
        payload = decode_token(refresh_token_str)
        if not payload or payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token.",
            )

        user_id = payload.get("sub")
        user = await self.user_repo.get_by_id(user_id)
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User associated with token not found or inactive.",
            )

        new_access_token = create_access_token(subject=user.id)
        new_refresh_token = create_refresh_token(subject=user.id)

        user_resp = UserResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
            last_login=user.last_login,
        )

        return TokenResponse(
            access_token=new_access_token,
            refresh_token=new_refresh_token,
            user=user_resp,
        )

    async def login_with_otp(
        self,
        email: str,
        otp_code: str,
        purpose: str = "login_2fa",
        ip_address: Optional[str] = None,
    ) -> TokenResponse:
        from app.services.otp_service import OtpService

        otp_service = OtpService(self.db)
        await otp_service.verify_otp(email=email, otp_code=otp_code, purpose=purpose)

        # Retrieve user or auto-provision analyst profile
        user = await self.user_repo.get_by_email(email)
        if not user:
            name_part = email.split("@")[0].replace(".", " ").title()
            user = UserModel(
                email=email,
                full_name=name_part if name_part else "SOC Analyst",
                hashed_password=get_password_hash("ThreatLensOTPAuth!"),
                role="analyst",
            )
            user = await self.user_repo.create(user)

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This analyst account has been deactivated.",
            )

        await self.user_repo.update_last_login(user.id)

        # Audit log
        audit = AuditLogModel(
            user_id=user.id,
            action="USER_LOGIN_OTP",
            ip_address=ip_address,
            details={"email": user.email, "purpose": purpose},
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        access_token = create_access_token(subject=user.id)
        refresh_token = create_refresh_token(subject=user.id)

        user_resp = UserResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
            last_login=datetime.now(timezone.utc),
        )

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=user_resp,
        )
