import os
import pytest
from fastapi.testclient import TestClient
from app.main import app


def test_incident_report_generation_audit():
    client = TestClient(app)

    # 1. Login or register
    r_login = client.post("/api/auth/register", json={
        "email": "report.auditor@threatlens.sec",
        "password": "ReportPassword123!",
        "full_name": "Report Auditor",
        "role": "admin"
    })
    if r_login.status_code != 201:
        r_login = client.post("/api/auth/login", json={
            "email": "report.auditor@threatlens.sec",
            "password": "ReportPassword123!"
        })
    assert r_login.status_code in [200, 201]
    token = r_login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Create case and upload phishing sample
    case = client.post("/api/investigations", json={
        "title": "Targeted Spearphishing Campaign",
        "summary": "Audit report case"
    }, headers=headers).json()
    inv_id = case["id"]

    phish_path = os.path.join(os.path.dirname(__file__), "..", "samples", "phishing.eml")
    with open(phish_path, "rb") as f:
        r_up = client.post(
            f"/api/investigations/{inv_id}/evidence/upload",
            files={"file": ("phishing.eml", f, "message/rfc822")},
            headers=headers
        )
    assert r_up.status_code == 201

    # 3. Generate Report
    r_rep = client.get(f"/api/investigations/{inv_id}/report", headers=headers)
    assert r_rep.status_code == 200
    report = r_rep.json()

    assert report.get("investigation_id") == inv_id
    assert report.get("title") == "Targeted Spearphishing Campaign"
    assert len(report.get("cryptographic_hashes", [])) > 0
    assert "sha256" in report["cryptographic_hashes"][0]
    assert len(report.get("findings", [])) > 0
    assert len(report.get("mitre_mappings", [])) > 0
    assert len(report.get("remediation_plan", [])) > 0
