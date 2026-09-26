from pydantic import BaseModel, EmailStr, Field


class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=6, description="User password (min 6 characters)")
    full_name: str = Field(..., min_length=2, description="Analyst full name")
    role: str = Field(default="analyst", description="User role")


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: "UserResponse"


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class OtpRequest(BaseModel):
    email: EmailStr
    purpose: str = Field(default="login_2fa", description="Security purpose identifier (e.g. login_2fa)")


class OtpVerifyRequest(BaseModel):
    email: EmailStr
    otp_code: str = Field(..., min_length=6, max_length=6, description="6-digit OTP code")
    purpose: str = Field(default="login_2fa", description="Security purpose identifier")


class OtpResponse(BaseModel):
    message: str
    email: str
    expires_in: int
    resend_cooldown: int
    delivery_provider: str
    dev_code: str | None = None


from app.schemas.user import UserResponse
TokenResponse.model_rebuild()
