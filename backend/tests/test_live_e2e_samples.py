import os
import json
import httpx

BASE_URL = "http://127.0.0.1:8000"
SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")

SAMPLES_TO_TEST = [
    ("safe.eml", "Benign Corporate Email with Valid DKIM/SPF"),
    ("sample_quishing.eml", "QR Code Quishing Threat"),
    ("sample_macro_docm.eml", "Weaponized Macro Attachment Infiltration"),
    ("sample_executive_impersonation.eml", "CEO Wire Transfer & BEC Impersonation"),
    ("sample_lookalike_subdomain.eml", "Subdomain Brand Masquerade Spoofing"),
    ("sample_weak_dkim.eml", "Deprecated Weak DKIM Key Authentication"),
]

def run_qa_e2e():
    client = httpx.Client(base_url=BASE_URL, timeout=30.0)
    
    print(">>> STEP 1: Verifying Live Health Endpoint")
    h = client.get("/health").json()
    print("Health:", h)
    assert h["status"] == "healthy"
    
    print("\n>>> STEP 2: Authenticating QA Analyst")
    reg_body = {
        "email": f"qa.lead.{os.getpid()}@threatlens.sec",
        "password": "ComprehensiveQAPassword2026!",
        "full_name": "Senior SOC QA Engineer",
        "role": "admin"
    }
    r_auth = client.post("/api/auth/register", json=reg_body)
    if r_auth.status_code != 201:
        # Try login
        r_auth = client.post("/api/auth/login", data={"username": reg_body["email"], "password": reg_body["password"]})
    assert r_auth.status_code in (200, 201), f"Auth failed: {r_auth.text}"
    token = r_auth.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    print(f"Authenticated as {reg_body['email']} (Token: {token[:15]}...)")

    results = {}

    print("\n>>> STEP 3: Ingesting & Analyzing 6 Core Synthetic Corpus Samples")
    for filename, description in SAMPLES_TO_TEST:
        file_path = os.path.join(SAMPLES_DIR, filename)
        assert os.path.exists(file_path), f"Sample file missing: {file_path}"
        
        # 1. Create investigation
        case_payload = {
            "title": f"QA Case: {filename}",
            "summary": description
        }
        case_res = client.post("/api/investigations", json=case_payload, headers=headers)
        assert case_res.status_code == 201, f"Failed creating case for {filename}: {case_res.text}"
        inv = case_res.json()
        inv_id = inv["id"]
        
        # 2. Upload evidence
        with open(file_path, "rb") as f:
            files = {"file": (filename, f, "message/rfc822")}
            upload_res = client.post(f"/api/investigations/{inv_id}/evidence/upload", files=files, headers=headers)
        assert upload_res.status_code == 201, f"Failed uploading evidence for {filename}: {upload_res.text}"
        ev = upload_res.json()
        
        # 3. Fetch updated case evaluation
        updated_inv = client.get(f"/api/investigations/{inv_id}", headers=headers).json()
        
        # 4. Fetch findings
        findings_res = client.get(f"/api/investigations/{inv_id}/findings", headers=headers).json()
        
        # 5. Fetch report
        report_res = client.get(f"/api/investigations/{inv_id}/report", headers=headers).json()
        
        results[filename] = {
            "case_id": inv_id,
            "evidence_id": ev["id"],
            "sha256": ev.get("sha256", ""),
            "threat_score": updated_inv.get("threat_score"),
            "severity": updated_inv.get("severity"),
            "classification": updated_inv.get("classification"),
            "confidence": updated_inv.get("confidence"),
            "attack_types": updated_inv.get("attack_types", []),
            "summary": updated_inv.get("summary", ""),
            "total_findings": findings_res.get("total", len(findings_res.get("items", []))),
            "findings": [
                {
                    "type": f.get("type"),
                    "severity": f.get("severity"),
                    "confidence": f.get("confidence"),
                    "source": f.get("analyzer_source"),
                    "score_impact": f.get("score_impact"),
                    "explanation": f.get("explanation"),
                }
                for f in findings_res.get("items", [])
            ],
            "report_mitre_count": len(report_res.get("mitre_mappings", [])),
            "report_remediation_count": len(report_res.get("remediation_plan", [])),
        }

        print(f"\n[{filename}] -> Score: {updated_inv.get('threat_score')}/100 | Severity: {updated_inv.get('severity')} | Class: {updated_inv.get('classification')} | Conf: {updated_inv.get('confidence')} | Findings: {results[filename]['total_findings']}")
        for f in results[filename]["findings"]:
            print(f"   • [{f['severity']}] {f['type']} (Impact: {f['score_impact']}, Conf: {f['confidence']}, Src: {f['source']}): {f['explanation'][:80]}...")

    output_path = os.path.join(os.path.dirname(__file__), "qa_live_results.json")
    with open(output_path, "w", encoding="utf-8") as out:
        json.dump(results, out, indent=2)
    print(f"\n>>> Saved full telemetry dump to {output_path}")

    # Database & Dashboard verification
    dash = client.get("/api/dashboard/stats", headers=headers).json()
    print("\n>>> STEP 4: Live SOC Dashboard Aggregation Status:")
    print("Overview:", dash.get("overview"))
    print("Severity Breakdown:", dash.get("severity_breakdown"))
    print("Classification Breakdown:", dash.get("classification_breakdown"))

if __name__ == "__main__":
    run_qa_e2e()
