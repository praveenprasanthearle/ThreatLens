import os
import sys
import httpx

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")

def main():
    base_url = "http://127.0.0.1:8000"
    client = httpx.Client(base_url=base_url, timeout=10.0)

    print("1. Testing /health endpoint...")
    r = client.get("/health")
    print("Status:", r.status_code, "Body:", r.json())
    assert r.status_code == 200

    print("\n2. Testing /api/auth/register endpoint...")
    user_payload = {
        "email": "m2.analyst@threatlens.sec",
        "password": "SecurePassword123!",
        "full_name": "Senior Evidence Forensics Specialist",
        "role": "investigator",
    }
    r = client.post("/api/auth/register", json=user_payload)
    print("Status:", r.status_code)
    assert r.status_code == 201
    auth_data = r.json()
    token = auth_data["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    print("\n3. Creating Investigation Case for Evidence Pipeline...")
    inv_payload = {
        "title": "Operation RedHarpoon: Multi-Vector Phishing Case",
        "summary": "Forensic ingestion of .eml files and suspicious URL telemetry.",
    }
    r = client.post("/api/investigations", json=inv_payload, headers=headers)
    assert r.status_code == 201
    inv_id = r.json()["id"]
    print("Case Created:", inv_id)

    print("\n4. Uploading synthetic 'phishing.eml' to Case...")
    phish_path = os.path.join(SAMPLES_DIR, "phishing.eml")
    with open(phish_path, "rb") as f:
        files = {"file": ("phishing.eml", f, "message/rfc822")}
        r = client.post(f"/api/investigations/{inv_id}/evidence/upload", files=files, headers=headers)
    print("Status:", r.status_code)
    assert r.status_code == 201
    ev1 = r.json()
    print("Evidence ID:", ev1["id"], "SHA-256:", ev1["sha256_hash"][:24] + "...")
    print("Extracted Sender Domain:", ev1["parsed_data"]["sender"]["domain"])
    print("SPF Verdict:", ev1["parsed_data"]["authentication"]["spf"]["status"])
    print("Extracted URLs Count:", len(ev1["parsed_data"]["urls"]))

    print("\n5. Submitting raw BEC email text...")
    bec_path = os.path.join(SAMPLES_DIR, "bec.eml")
    with open(bec_path, "r", encoding="utf-8") as f:
        bec_text = f.read()
    r = client.post(f"/api/investigations/{inv_id}/evidence/raw-email", json={
        "raw_content": bec_text,
        "filename": "executive_wire_lure.eml",
    }, headers=headers)
    assert r.status_code == 201
    ev2 = r.json()
    print("Evidence ID:", ev2["id"], "Reply-To Mismatch:", ev2["parsed_data"]["inconsistencies"]["reply_to_mismatch"])

    print("\n6. Submitting Suspicious URL...")
    r = client.post(f"/api/investigations/{inv_id}/evidence/url", json={
        "url": "http://198.51.100.44:8080/vpn/portal.php?auth=1",
    }, headers=headers)
    assert r.status_code == 201
    ev3 = r.json()
    print("Evidence ID:", ev3["id"], "IP-Based URL:", ev3["parsed_data"]["url_analysis"]["is_ip_address"])

    print("\n7. Listing all evidence artifacts for case...")
    r = client.get(f"/api/investigations/{inv_id}/evidence", headers=headers)
    assert r.status_code == 200
    print("Total Ingested Evidence in Case:", r.json()["total"])
    assert r.json()["total"] == 3

    print("\n>>> ALL MILESTONE 2 LIVE CHECKS PASSED PERFECTLY! <<<")

if __name__ == "__main__":
    main()
