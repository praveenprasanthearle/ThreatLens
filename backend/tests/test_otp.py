import asyncio
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.otp_service import OtpService


@pytest.fixture
def client():
    return TestClient(app)


@pytest.mark.asyncio
async def test_otp_generation_and_verification_flow():
    otp_service = OtpService(db=None)
    email = "analyst.qa@threatlens.sec"
    purpose = "login_2fa"

    # 1. Request OTP
    req_res = await otp_service.request_otp(email=email, purpose=purpose)
    assert req_res["email"] == email
    assert req_res["expires_in"] == 300
    assert "dev_code" in req_res
    code = req_res["dev_code"]
    assert len(code) == 6

    # 2. Resend Cooldown Test
    with pytest.raises(Exception) as excinfo:
        await otp_service.request_otp(email=email, purpose=purpose)
    assert "Resend cooldown active" in str(excinfo.value)

    # 3. Invalid OTP Verification
    with pytest.raises(Exception) as excinfo:
        await otp_service.verify_otp(email=email, otp_code="000000", purpose=purpose)
    assert "Invalid verification code" in str(excinfo.value)

    # 4. Valid Verification
    verified = await otp_service.verify_otp(email=email, otp_code=code, purpose=purpose)
    assert verified is True

    # 5. Single-Use Invalidation Test (cannot re-use same code)
    with pytest.raises(Exception) as excinfo:
        await otp_service.verify_otp(email=email, otp_code=code, purpose=purpose)
    assert "No active verification code found" in str(excinfo.value)


@pytest.mark.asyncio
async def test_otp_max_attempts_lockout():
    otp_service = OtpService(db=None)
    email = "lockout.target@threatlens.sec"
    purpose = "test_lock"

    res = await otp_service.request_otp(email=email, purpose=purpose)
    correct_code = res["dev_code"]

    # Fail 3 times
    for _ in range(3):
        try:
            await otp_service.verify_otp(email=email, otp_code="999999", purpose=purpose)
        except Exception:
            pass

    # 4th attempt or even with correct code now fails because attempts were exceeded
    with pytest.raises(Exception) as excinfo:
        await otp_service.verify_otp(email=email, otp_code=correct_code, purpose=purpose)
    assert "exceeded" in str(excinfo.value).lower() or "no active" in str(excinfo.value).lower()


def test_otp_api_endpoints(client):
    # 1. Request OTP via API
    r_req = client.post("/api/auth/otp/request", json={
        "email": "api.analyst@threatlens.sec",
        "purpose": "login_2fa",
    })
    assert r_req.status_code == 200
    data = r_req.json()
    assert data["delivery_provider"] in ["dev_console", "smtp"]
    assert "dev_code" in data
    code = data["dev_code"]

    # 2. Verify OTP via API
    r_verify = client.post("/api/auth/otp/verify", json={
        "email": "api.analyst@threatlens.sec",
        "otp_code": code,
        "purpose": "login_2fa",
    })
    assert r_verify.status_code == 200
    token_data = r_verify.json()
    assert "access_token" in token_data
    assert token_data["user"]["email"] == "api.analyst@threatlens.sec"
