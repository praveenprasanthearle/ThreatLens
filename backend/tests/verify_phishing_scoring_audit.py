import asyncio
import os
import sys
from httpx import ASGITransport, AsyncClient
from app.main import app

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


async def run_synthetic_audit():
    print("=" * 70)
    print(" THREATLENS SCORING & CLASSIFICATION CONSISTENCY VERIFICATION")
    print("=" * 70)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Register Analyst
        reg_payload = {
            "email": "audit.officer@threatlens.sec",
            "password": "ForensicAudit2026!",
            "full_name": "Chief Threat Forensics Officer",
            "role": "admin",
        }
        r = await client.post("/api/auth/register", json=reg_payload)
        assert r.status_code == 201, f"Failed registration: {r.text}"
        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        print("\n[+] Analyst Registered & Authenticated")

        # 2. Create Investigation Case
        inv_payload = {
            "title": "Synthetic Audit: Lookalike Domain + Urgency Coercion Attack",
            "summary": "Forensic case created to verify scoring pipeline consistency.",
        }
        r = await client.post("/api/investigations", json=inv_payload, headers=headers)
        assert r.status_code == 201
        inv = r.json()
        inv_id = inv["id"]
        print(f"[+] Investigation Created: {inv_id}")

        # 3. Ingest Targeted Phishing Artifact (with Lookalike domain & Urgency lures)
        phish_eml_path = os.path.join(SAMPLES_DIR, "phishing.eml")
        with open(phish_eml_path, "rb") as f:
            files = {"file": ("phishing_audit_sample.eml", f, "message/rfc822")}
            r = await client.post(f"/api/investigations/{inv_id}/evidence/upload", files=files, headers=headers)
        assert r.status_code == 201
        ev = r.json()
        print(f"[+] Evidence Ingested: {ev['id']} (SHA256: {ev['sha256_hash'][:24]}...)")

        # 4. Trigger Analysis Pipeline
        r = await client.post(f"/api/investigations/{inv_id}/analyze", headers=headers)
        assert r.status_code == 200
        analysis = r.json()

        print("\n" + "-" * 70)
        print(" ANALYSIS ASSESSMENT RESULTS:")
        print("-" * 70)
        print(f"  • Investigation ID:       {analysis['investigation_id']}")
        print(f"  • Deterministic Risk Score: {analysis['threat_score']} / 100")
        print(f"  • Risk Severity Tier:      {analysis['severity']}")
        print(f"  • Detection Confidence:    {(analysis['confidence'] * 100):.0f}%")
        print(f"  • Primary Classification:  {analysis['classification']}")
        print(f"  • Identified Attack Types: {', '.join(analysis['attack_types'])}")
        print(f"  • Total Findings Count:    {analysis['findings_count']}")
        print(f"  • Narrative Summary:       {analysis['summary']}")
        print("-" * 70)

        # Assertions
        assert analysis["threat_score"] >= 81 or analysis["threat_score"] >= 61
        assert analysis["classification"] == "PHISHING"
        assert analysis["confidence"] >= 0.85
        assert "phishing" in analysis["summary"].lower()
        assert analysis["findings_count"] >= 2

        # 5. Fetch Full Forensic Incident Report
        r = await client.get(f"/api/investigations/{inv_id}/report", headers=headers)
        assert r.status_code == 200
        report = r.json()
        print(f"\n[+] Forensic Incident Report Generated:")
        print(f"  • Report Status:     {report['status']}")
        print(f"  • MITRE Mappings:    {len(report['mitre_mappings'])} tactics identified")
        for m in report['mitre_mappings']:
            print(f"    - [{m['technique_id']}] {m['technique_name']} ({m['tactic']})")
        print(f"  • Remediation Steps: {len(report['remediation_plan'])} actions prescribed")
        for rec in report['remediation_plan']:
            print(f"    - [{rec['priority']}] {rec['action']} -> {rec['target']}")

        # 6. Verify Instant Threat Scanner on the Same Lure
        with open(phish_eml_path, "r", encoding="utf-8", errors="replace") as f:
            eml_text = f.read()
        scan_r = await client.post("/api/scanner/quick-scan", json={
            "scan_type": "EML",
            "content": eml_text,
        }, headers=headers)
        assert scan_r.status_code == 200
        scan_data = scan_r.json()
        print(f"\n[+] Instant Threat Scanner Pipeline Verified:")
        print(f"  • Quick Scan ID:          {scan_data['scan_id']}")
        print(f"  • Quick Scan Score:       {scan_data['threat_score']} / 100 ({scan_data['severity']})")
        print(f"  • Quick Scan Confidence:  {(scan_data['confidence'] * 100):.0f}%")
        print(f"  • Quick Scan Classification: {scan_data['classification']}")
        assert scan_data["threat_score"] == analysis["threat_score"]
        assert scan_data["classification"] == analysis["classification"]

        print("\n" + "=" * 70)
        print(" [SUCCESS] SCORING AND CLASSIFICATION PIPELINE IS 100% CONSISTENT!")
        print("=" * 70)


if __name__ == "__main__":
    asyncio.run(run_synthetic_audit())
