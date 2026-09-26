import time
import pytest
from fastapi.testclient import TestClient
from app.main import app


def test_performance_audit():
    client = TestClient(app)

    # Auth
    r_login = client.post("/api/auth/register", json={
        "email": "perf.tester@threatlens.sec",
        "password": "PerfPassword123!",
        "full_name": "Perf Tester",
        "role": "admin"
    })
    if r_login.status_code != 201:
        r_login = client.post("/api/auth/login", json={
            "email": "perf.tester@threatlens.sec",
            "password": "PerfPassword123!"
        })
    assert r_login.status_code in [200, 201]
    token = r_login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Benchmark Instant Threat Scanner
    t0 = time.perf_counter()
    scan_payload = {
        "scan_type": "URL",
        "content": "http://198.51.100.44:8080/vpn/login.php?dest=https://xn--appl-43d.com&redirect=http://bit.ly/malicious-link",
    }
    r_scan = client.post("/api/scanner/quick-scan", json=scan_payload, headers=headers)
    t1 = time.perf_counter()
    scan_ms = (t1 - t0) * 1000
    assert r_scan.status_code == 200
    assert scan_ms < 2000, f"Scanner too slow: {scan_ms} ms"

    # 2. Benchmark Synthetic Email Ingestion
    case = client.post("/api/investigations", json={"title": "Perf Test Case"}, headers=headers).json()
    inv_id = case["id"]

    synthetic_eml = """From: "CEO John" <ceo@external-fraud.org>
To: target@corporate.com
Subject: URGENT: Wire Settlement Immediate Action Required
Date: Wed, 16 Sep 2026 10:00:00 +0000
Message-ID: <perf-001@external-fraud.org>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Please review the attached invoices immediately:
Link 1: http://198.51.100.55/login
Link 2: https://bit.ly/secure-auth
Link 3: https://microsoft.com.account-verification.xyz/mfa
Link 4: http://micros0ft-portal.net/update
Link 5: https://login.secure-bank.top/wire

Wire funds to Account #88492023 immediately. Strictly confidential.
"""

    t0 = time.perf_counter()
    r_ev = client.post(f"/api/investigations/{inv_id}/evidence/raw-email", json={
        "raw_content": synthetic_eml,
        "filename": "synthetic_perf_test.eml",
    }, headers=headers)
    t1 = time.perf_counter()
    ingest_ms = (t1 - t0) * 1000
    assert r_ev.status_code == 201
    assert ingest_ms < 3000, f"Ingestion too slow: {ingest_ms} ms"

    # 3. Findings Retrieval
    r_find = client.get(f"/api/investigations/{inv_id}/findings", headers=headers)
    assert r_find.status_code == 200
    findings = r_find.json().get("items", [])
    assert len(findings) > 0

    # 4. Dashboard Stats
    r_dash = client.get("/api/dashboard/stats", headers=headers)
    assert r_dash.status_code == 200

    # 5. Incident Report Generation
    r_rep = client.get(f"/api/investigations/{inv_id}/report", headers=headers)
    assert r_rep.status_code == 200
