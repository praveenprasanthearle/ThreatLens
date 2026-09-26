import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app


@pytest.mark.asyncio
async def test_dashboard_and_investigations():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Register user
        reg_res = await ac.post("/api/auth/register", json={
            "email": "investigator.alice@threatlens.sec",
            "password": "SecurePassword123!",
            "full_name": "Alice Cyber, Threat Hunter",
            "role": "investigator",
        })
        token = reg_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Fetch empty dashboard stats
        dash_res = await ac.get("/api/dashboard/stats", headers=headers)
        assert dash_res.status_code == 200
        dash_data = dash_res.json()
        assert "overview" in dash_data
        assert "distribution" in dash_data
        assert "recent_investigations" in dash_data

        # 2. Create an investigation
        inv_payload = {
            "title": "Suspicious Executive Wire Transfer Phish",
            "summary": "Urgent CFO wire request with spoofed domain.",
        }
        create_res = await ac.post("/api/investigations", json=inv_payload, headers=headers)
        assert create_res.status_code == 201
        created_inv = create_res.json()
        inv_id = created_inv["id"]
        assert inv_id.startswith("INV-")
        assert created_inv["title"] == "Suspicious Executive Wire Transfer Phish"

        # 3. List investigations
        list_res = await ac.get("/api/investigations", headers=headers)
        assert list_res.status_code == 200
        list_data = list_res.json()
        assert list_data["total"] >= 1
        assert any(i["id"] == inv_id for i in list_data["items"])

        # 4. Get specific investigation
        get_res = await ac.get(f"/api/investigations/{inv_id}", headers=headers)
        assert get_res.status_code == 200
        assert get_res.json()["id"] == inv_id

        # 5. Delete investigation
        del_res = await ac.delete(f"/api/investigations/{inv_id}", headers=headers)
        assert del_res.status_code == 200

        # Verify not found after deletion
        not_found_res = await ac.get(f"/api/investigations/{inv_id}", headers=headers)
        assert not_found_res.status_code == 404
