import os
import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


@pytest.mark.asyncio
async def test_evidence_ingestion_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Register user
        reg_res = await ac.post("/api/auth/register", json={
            "email": "evidence.tester@threatlens.sec",
            "password": "SecurePassword123!",
            "full_name": "Forensic Ingestion Tester",
            "role": "investigator",
        })
        token = reg_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Create investigation
        inv_res = await ac.post("/api/investigations", json={
            "title": "Evidence Pipeline Test Case",
        }, headers=headers)
        inv_id = inv_res.json()["id"]

        # 1. Test .eml file upload
        phish_path = os.path.join(SAMPLES_DIR, "phishing.eml")
        with open(phish_path, "rb") as f:
            files = {"file": ("phishing.eml", f, "message/rfc822")}
            upload_res = await ac.post(f"/api/investigations/{inv_id}/evidence/upload", files=files, headers=headers)
        assert upload_res.status_code == 201
        up_data = upload_res.json()
        assert up_data["evidence_type"] == "EML"
        assert up_data["processing_status"] == "PARSED"
        assert "parsed_data" in up_data
        assert up_data["parsed_data"]["sender"]["domain"] == "micros0ft-support-alert.xyz"
        ev_id = up_data["id"]

        # 2. Test raw email input
        raw_res = await ac.post(f"/api/investigations/{inv_id}/evidence/raw-email", json={
            "raw_content": "From: test@spoof.xyz\nTo: victim@company.com\nSubject: Test Raw\n\nClick http://bad-link.xyz",
            "filename": "pasted_note.eml",
        }, headers=headers)
        assert raw_res.status_code == 201
        assert raw_res.json()["evidence_type"] == "EML"

        # 3. Test suspicious URL input
        url_res = await ac.post(f"/api/investigations/{inv_id}/evidence/url", json={
            "url": "http://198.51.100.44:8080/secure/login.php?id=99",
        }, headers=headers)
        assert url_res.status_code == 201
        url_data = url_res.json()
        assert url_data["evidence_type"] == "URL"
        assert url_data["parsed_data"]["url_analysis"]["is_ip_address"] is True

        # 4. Test list evidence for case
        list_res = await ac.get(f"/api/investigations/{inv_id}/evidence", headers=headers)
        assert list_res.status_code == 200
        assert list_res.json()["total"] == 3

        # 5. Test get evidence detail
        get_res = await ac.get(f"/api/investigations/{inv_id}/evidence/{ev_id}", headers=headers)
        assert get_res.status_code == 200
        assert get_res.json()["id"] == ev_id
        assert len(get_res.json()["sha256_hash"]) == 64
