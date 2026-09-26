from fastapi import APIRouter, Depends, Request, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.api.deps import get_db, get_current_user
from app.models.user import UserModel
from app.schemas.auth import (
    UserRegisterRequest,
    UserLoginRequest,
    TokenResponse,
    RefreshTokenRequest,
    OtpRequest,
    OtpVerifyRequest,
    OtpResponse,
)
from app.schemas.user import UserResponse
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(
    req: UserRegisterRequest,
    request: Request,
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Register a new cybersecurity analyst/investigator account."""
    client_ip = request.client.host if request.client else None
    service = AuthService(db)
    return await service.register(req, ip_address=client_ip)


@router.post("/login", response_model=TokenResponse)
async def login(
    req: UserLoginRequest,
    request: Request,
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Authenticate with email and password to receive JWT tokens."""
    client_ip = request.client.host if request.client else None
    service = AuthService(db)
    return await service.login(req, ip_address=client_ip)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(
    req: RefreshTokenRequest,
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Rotate JWT refresh token for a fresh access token."""
    service = AuthService(db)
    return await service.refresh_token(req.refresh_token)


@router.post("/otp/request", response_model=OtpResponse)
async def request_otp(
    req: OtpRequest,
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Request a single-use cryptographically secure OTP code sent to analyst email."""
    from app.services.otp_service import OtpService
    service = OtpService(db)
    res = await service.request_otp(email=str(req.email), purpose=req.purpose)
    return OtpResponse(**res)


@router.post("/otp/verify", response_model=TokenResponse)
async def verify_otp(
    req: OtpVerifyRequest,
    request: Request,
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Verify single-use OTP code and receive authenticated analyst session tokens."""
    client_ip = request.client.host if request.client else None
    service = AuthService(db)
    return await service.login_with_otp(
        email=str(req.email),
        otp_code=req.otp_code,
        purpose=req.purpose,
        ip_address=client_ip,
    )


@router.get("/me", response_model=UserResponse)
async def get_current_user_profile(
    current_user: UserModel = Depends(get_current_user),
):
    """Get the authenticated analyst profile."""
    return UserResponse(
        id=current_user.id or "",
        email=current_user.email,
        full_name=current_user.full_name,
        role=current_user.role,
        is_active=current_user.is_active,
        created_at=current_user.created_at,
        last_login=current_user.last_login,
    )


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    current_user: UserModel = Depends(get_current_user),
):
    """Logout current analyst session."""
    return {"message": "Successfully logged out of ThreatLens session."}
