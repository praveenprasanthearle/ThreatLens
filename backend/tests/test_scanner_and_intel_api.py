import os
import pytest
from httpx import ASGITransport, AsyncClient
from app.main import app

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


@pytest.mark.asyncio
async def test_scanner_quick_scan_url():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register user
        reg_payload = {
            "email": "scanner.analyst@threatlens.sec",
            "password": "TestPassword123!",
            "full_name": "Scanner Specialist",
            "role": "investigator",
        }
        r = await client.post("/api/auth/register", json=reg_payload)
        assert r.status_code == 201
        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Quick scan suspicious URL
        scan_payload = {
            "scan_type": "URL",
            "content": "http://198.51.100.99:8080/phish/portal?auth=1",
        }
        r = await client.post("/api/scanner/quick-scan", json=scan_payload, headers=headers)
        assert r.status_code == 200
        data = r.json()
        assert data["threat_score"] > 0
        assert len(data["findings"]) > 0
        assert data["scan_type"] == "URL"

        # Promote quick scan to case
        promote_payload = {
            "scan_id": data["scan_id"],
            "title": "Promoted IP Phishing Threat Case",
            "parsed_evidence": data["parsed_evidence"],
            "findings": data["findings"],
            "threat_score": data["threat_score"],
            "severity": data["severity"],
            "confidence": data["confidence"],
            "classification": data["classification"],
            "attack_types": data["attack_types"],
        }
        r = await client.post("/api/scanner/promote", json=promote_payload, headers=headers)
        assert r.status_code == 201
        case = r.json()
        assert case["id"].startswith("INV-")
        assert case["threat_score"] == data["threat_score"]


@pytest.mark.asyncio
async def test_threat_intel_lookup():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register user
        reg_payload = {
            "email": "intel.analyst@threatlens.sec",
            "password": "TestPassword123!",
            "full_name": "Threat Intel Specialist",
            "role": "investigator",
        }
        r = await client.post("/api/auth/register", json=reg_payload)
        assert r.status_code == 201
        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Lookup typosquat / lookalike domain
        r = await client.get("/api/intel/lookup?query=micros0ft-security.com", headers=headers)
        assert r.status_code == 200
        res = r.json()
        assert res["risk_score"] > 50
        assert res["lookalike_analysis"]["is_lookalike"] is True
        assert res["lookalike_analysis"]["target_brand"] == "Microsoft"


@pytest.mark.asyncio
async def test_investigation_findings_and_report_endpoints():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register user
        reg_payload = {
            "email": "report.analyst@threatlens.sec",
            "password": "TestPassword123!",
            "full_name": "Forensic Audit Lead",
            "role": "investigator",
        }
        r = await client.post("/api/auth/register", json=reg_payload)
        assert r.status_code == 201
        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Create case
        r = await client.post("/api/investigations", json={
            "title": "Full Incident Audit Case",
            "summary": "Forensic test for findings and reports.",
        }, headers=headers)
        assert r.status_code == 201
        inv_id = r.json()["id"]

        # Ingest phishing sample
        phish_path = os.path.join(SAMPLES_DIR, "phishing.eml")
        with open(phish_path, "rb") as f:
            files = {"file": ("phishing.eml", f, "message/rfc822")}
            r = await client.post(f"/api/investigations/{inv_id}/evidence/upload", files=files, headers=headers)
        assert r.status_code == 201

        # Fetch findings
        r = await client.get(f"/api/investigations/{inv_id}/findings", headers=headers)
        assert r.status_code == 200
        findings_data = r.json()
        assert findings_data["total"] > 0

        # Trigger re-analysis
        r = await client.post(f"/api/investigations/{inv_id}/analyze", headers=headers)
        assert r.status_code == 200
        analysis_res = r.json()
        assert analysis_res["threat_score"] > 0
        assert analysis_res["classification"] in ["PHISHING", "BEC", "SPOOFING", "SUSPICIOUS"]

        # Fetch incident report
        r = await client.get(f"/api/investigations/{inv_id}/report", headers=headers)
        assert r.status_code == 200
        report = r.json()
        assert report["investigation_id"] == inv_id
        assert len(report["cryptographic_hashes"]) >= 1
        assert len(report["mitre_mappings"]) > 0
        assert len(report["remediation_plan"]) > 0
