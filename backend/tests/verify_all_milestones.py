import os
import sys
import httpx

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")

def run_e2e_verification():
    from app.main import app
    from httpx import ASGITransport, AsyncClient
    import asyncio

    async def _async_test():
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            print("=== [1/12] Verifying /health ===")
            r = await client.get("/health")
            assert r.status_code == 200
            print("  Health OK:", r.json())

            print("\n=== [2/12] Registering Analyst User ===")
            reg_payload = {
                "email": "lead.soc.analyst@threatlens.sec",
                "password": "SecurePassword123!",
                "full_name": "Lead Forensic Investigator",
                "role": "investigator",
            }
            r = await client.post("/api/auth/register", json=reg_payload)
            assert r.status_code == 201
            auth_data = r.json()
            token = auth_data["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            print("  Auth token acquired for:", auth_data["user"]["email"])

            print("\n=== [3/12] Creating Forensic Investigation Case ===")
            inv_payload = {
                "title": "Operation RedHarpoon: Multi-Vector Targeted Attack",
                "summary": "Targeted credential harvesting and BEC wire transfer campaign.",
            }
            r = await client.post("/api/investigations", json=inv_payload, headers=headers)
            assert r.status_code == 201
            inv_id = r.json()["id"]
            print("  Case Created:", inv_id)

            print("\n=== [4/12] Ingesting Phishing .EML & Auto-Analyzing ===")
            phish_path = os.path.join(SAMPLES_DIR, "phishing.eml")
            with open(phish_path, "rb") as f:
                files = {"file": ("phishing.eml", f, "message/rfc822")}
                r = await client.post(f"/api/investigations/{inv_id}/evidence/upload", files=files, headers=headers)
            assert r.status_code == 201
            ev1 = r.json()
            print("  Evidence Ingested:", ev1["id"], "| Sender Domain:", ev1["parsed_data"]["sender"]["domain"])

            print("\n=== [5/12] Checking Case Findings & Updated Threat Score ===")
            r = await client.get(f"/api/investigations/{inv_id}/findings", headers=headers)
            assert r.status_code == 200
            findings_data = r.json()
            print(f"  Total Findings: {findings_data['total']}")
            for f in findings_data["items"][:3]:
                print(f"    - [{f['severity']}] {f['type']}: {f['explanation'][:70]}...")

            r = await client.get(f"/api/investigations/{inv_id}", headers=headers)
            case_data = r.json()
            print(f"  Updated Case Threat Score: {case_data['threat_score']}/100 | Severity: {case_data['severity']} | Classification: {case_data['classification']}")
            assert case_data["threat_score"] > 0

            print("\n=== [6/12] Verifying Phase 1: Quishing (QR Phishing) Ingestion ===")
            quish_case_res = await client.post("/api/investigations", json={"title": "Quishing Incident 2026"}, headers=headers)
            quish_case_id = quish_case_res.json()["id"]
            quish_path = os.path.join(SAMPLES_DIR, "sample_quishing.eml")
            with open(quish_path, "rb") as f:
                files = {"file": ("sample_quishing.eml", f, "message/rfc822")}
                r = await client.post(f"/api/investigations/{quish_case_id}/evidence/upload", files=files, headers=headers)
            assert r.status_code == 201
            quish_findings_res = await client.get(f"/api/investigations/{quish_case_id}/findings", headers=headers)
            quish_types = [f["type"] for f in quish_findings_res.json()["items"]]
            assert "QUISHING_DETECTED" in quish_types
            print(f"  Quishing Findings Verified: {quish_types}")

            print("\n=== [7/12] Verifying Phase 1: Macro-Enabled Document Ingestion ===")
            macro_case_res = await client.post("/api/investigations", json={"title": "Macro Document Infiltration"}, headers=headers)
            macro_case_id = macro_case_res.json()["id"]
            macro_path = os.path.join(SAMPLES_DIR, "sample_macro_docm.eml")
            with open(macro_path, "rb") as f:
                files = {"file": ("sample_macro_docm.eml", f, "message/rfc822")}
                r = await client.post(f"/api/investigations/{macro_case_id}/evidence/upload", files=files, headers=headers)
            assert r.status_code == 201
            macro_case = (await client.get(f"/api/investigations/{macro_case_id}", headers=headers)).json()
            assert macro_case["classification"] == "MALWARE"
            print(f"  Macro Case Classification: {macro_case['classification']} | Score: {macro_case['threat_score']}")

            print("\n=== [8/12] Verifying Phase 1: Executive Impersonation / BEC Ingestion ===")
            bec_case_res = await client.post("/api/investigations", json={"title": "CEO Wire Fraud Attempt"}, headers=headers)
            bec_case_id = bec_case_res.json()["id"]
            bec_path = os.path.join(SAMPLES_DIR, "sample_executive_impersonation.eml")
            with open(bec_path, "rb") as f:
                files = {"file": ("sample_executive_impersonation.eml", f, "message/rfc822")}
                r = await client.post(f"/api/investigations/{bec_case_id}/evidence/upload", files=files, headers=headers)
            assert r.status_code == 201
            bec_case = (await client.get(f"/api/investigations/{bec_case_id}", headers=headers)).json()
            assert bec_case["classification"] == "BEC"
            print(f"  BEC Case Classification: {bec_case['classification']} | Score: {bec_case['threat_score']}")

            print("\n=== [9/12] Testing Instant Threat Scanner (Quick Scan) ===")
            scan_payload = {
                "scan_type": "URL",
                "content": "http://198.51.100.44:8080/vpn/login.php?dest=https://xn--appl-43d.com",
            }
            r = await client.post("/api/scanner/quick-scan", json=scan_payload, headers=headers)
            assert r.status_code == 200
            scan_res = r.json()
            print(f"  Scan ID: {scan_res['scan_id']} | Score: {scan_res['threat_score']} | Classification: {scan_res['classification']}")
            print(f"  Scan Findings: {len(scan_res['findings'])}")

            print("\n=== [10/12] Testing Threat Intelligence Matrix Lookup ===")
            r = await client.get("/api/intel/lookup?query=micros0ft-security-auth.com", headers=headers)
            assert r.status_code == 200
            intel_res = r.json()
            print(f"  Intel Target: {intel_res['normalized_target']}")
            print(f"  Risk Score: {intel_res['risk_score']}/100 ({intel_res['risk_level']})")

            print("\n=== [11/12] Generating Cryptographic Incident Report with Advanced MITRE Techniques ===")
            r = await client.get(f"/api/investigations/{inv_id}/report", headers=headers)
            assert r.status_code == 200
            report = r.json()
            print("  Report Case Ref:", report["investigation_id"])
            print("  Cryptographic Artifact Digests Count:", len(report["cryptographic_hashes"]))
            print("  MITRE ATT&CK Mappings Count:", len(report["mitre_mappings"]))
            print("  Remediation Actions Count:", len(report["remediation_plan"]))
            for rem in report["remediation_plan"][:2]:
                print(f"    - [{rem['priority']}] {rem['action']} -> {rem['target']}")

            print("\n=== [12/12] Verifying SOC Dashboard Aggregations ===")
            r = await client.get("/api/dashboard/stats", headers=headers)
            assert r.status_code == 200
            dash = r.json()
            print("  Dashboard Overview:", dash["overview"])
            print("  Recent Cases Count:", len(dash["recent_investigations"]))

            print("\n=======================================================")
            print(">>> ALL THREATLENS END-TO-END VERIFICATIONS PASSED! <<<")
            print("=======================================================")

    asyncio.run(_async_test())

if __name__ == "__main__":
    run_e2e_verification()
