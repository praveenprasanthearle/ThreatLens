import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app


@pytest.mark.asyncio
async def test_auth_flow():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Register new analyst
        register_payload = {
            "email": "analyst.john@threatlens.sec",
            "password": "SecurePassword123!",
            "full_name": "John Doe, Lead Forensic Analyst",
            "role": "analyst",
        }
        reg_res = await ac.post("/api/auth/register", json=register_payload)
        assert reg_res.status_code == 201
        reg_data = reg_res.json()
        assert "access_token" in reg_data
        assert "refresh_token" in reg_data
        assert reg_data["user"]["email"] == "analyst.john@threatlens.sec"
        assert reg_data["user"]["full_name"] == "John Doe, Lead Forensic Analyst"

        access_token = reg_data["access_token"]
        refresh_token = reg_data["refresh_token"]

        # 2. Duplicate registration should fail
        dup_res = await ac.post("/api/auth/register", json=register_payload)
        assert dup_res.status_code == 400

        # 3. Test login with correct credentials
        login_res = await ac.post("/api/auth/login", json={
            "email": "analyst.john@threatlens.sec",
            "password": "SecurePassword123!"
        })
        assert login_res.status_code == 200
        login_data = login_res.json()
        assert "access_token" in login_data

        # 4. Test login with bad password
        bad_login_res = await ac.post("/api/auth/login", json={
            "email": "analyst.john@threatlens.sec",
            "password": "WrongPassword!"
        })
        assert bad_login_res.status_code == 401

        # 5. Test protected route /api/auth/me
        headers = {"Authorization": f"Bearer {access_token}"}
        me_res = await ac.get("/api/auth/me", headers=headers)
        assert me_res.status_code == 200
        assert me_res.json()["email"] == "analyst.john@threatlens.sec"

        # 6. Test token refresh
        refresh_res = await ac.post("/api/auth/refresh", json={"refresh_token": refresh_token})
        assert refresh_res.status_code == 200
        assert "access_token" in refresh_res.json()
