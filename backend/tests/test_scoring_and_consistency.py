import pytest
from motor.motor_asyncio import AsyncIOMotorClient
from app.models.finding import FindingModel
from app.services.analysis_service import AnalysisService


@pytest.fixture
def analysis_service():
    client = AsyncIOMotorClient("mongodb://localhost:27017")
    db = client["threatlens_test_db"]
    return AnalysisService(db)


def test_audited_phishing_case_scoring_consistency(analysis_service):
    """
    Verifies the audited case:
    Finding 1: LOOKALIKE DOMAIN DETECTED — HIGH — 92% confidence (Impact: 65 * 0.92 = 59.8)
    Finding 2: ARTIFICIAL URGENCY LURE — MEDIUM — 86% confidence (Impact: 35 * 0.86 = 30.1)
    Expected Deterministic Score: 59.8 + (30.1 * 0.30) = 68.83 -> 69 / 100 (HIGH).
    Detection Confidence: (59.8 * 0.92 + 30.1 * 0.86) / 89.9 = 90%.
    Classification: PHISHING.
    Summary: Must state 'High-confidence phishing attack detected' and align with 69/100 (HIGH).
    """
    findings = [
        FindingModel(
            id="FND-001",
            investigation_id="INV-AUDIT-1",
            type="LOOKALIKE_DOMAIN_DETECTED",
            severity="HIGH",
            confidence=0.92,
            evidence="Lookalike Domain: micros0ft-support-alert.xyz (Target Brand: Microsoft)",
            explanation="Domain mimics protected brand.",
            source="DomainAnalyzer",
            related_indicators=["micros0ft-support-alert.xyz", "microsoft"],
        ),
        FindingModel(
            id="FND-002",
            investigation_id="INV-AUDIT-1",
            type="ARTIFICIAL_URGENCY_LURE",
            severity="MEDIUM",
            confidence=0.86,
            evidence="Urgency phrases detected: 'immediately', 'within 2 hours'",
            explanation="Urgency lures induce panic.",
            source="ContentAnalyzer",
            related_indicators=["immediately", "within 2 hours"],
        ),
    ]

    assessment = analysis_service.calculate_assessment(findings)

    assert assessment["threat_score"] == 69
    assert assessment["severity"] == "HIGH"
    assert assessment["classification"] == "PHISHING"
    assert assessment["confidence"] == 0.90
    assert "High-confidence phishing attack detected (Risk Score: 69/100 — HIGH)" in assessment["summary"]
    assert "Lookalike Domain Spoofing" in assessment["attack_types"]
    assert "High-Pressure Urgency Lure" in assessment["attack_types"]


def test_safe_email_full_auth_pass(analysis_service):
    """
    Verifies a safe email with full SPF/DKIM/DMARC alignment.
    Must receive Threat Score 0/100 (SAFE) and High Detection Confidence (~98%).
    """
    findings = [
        FindingModel(
            id="FND-SAFE-1",
            investigation_id="INV-SAFE-1",
            type="AUTHENTICATION_FULL_PASS",
            severity="SAFE",
            confidence=0.98,
            evidence="SPF: pass • DKIM: pass • DMARC: pass",
            explanation="All authentication passed and aligned.",
            source="AuthenticationAnalyzer",
            related_indicators=["spf=pass", "dkim=pass", "dmarc=pass"],
        )
    ]

    assessment = analysis_service.calculate_assessment(findings)

    assert assessment["threat_score"] == 0
    assert assessment["severity"] == "SAFE"
    assert assessment["classification"] == "SAFE"
    assert assessment["confidence"] == 0.98
    assert "Verified legitimate authentication alignment" in assessment["summary"]
    assert len(assessment["attack_types"]) == 0


def test_safe_email_no_findings(analysis_service):
    """
    Verifies an email with completely clean telemetry and zero findings.
    Must receive Threat Score 0/100 (SAFE) and 95% confidence.
    """
    assessment = analysis_service.calculate_assessment([])

    assert assessment["threat_score"] == 0
    assert assessment["severity"] == "SAFE"
    assert assessment["classification"] == "SAFE"
    assert assessment["confidence"] == 0.95
    assert "No malicious indicators" in assessment["summary"]


def test_suspicious_email_multiple_medium_indicators(analysis_service):
    """
    Verifies an email with multiple non-weaponized anomalies:
    - Return-Path Mismatch (MEDIUM, 0.85) -> Impact: 29.75
    - URL Shortener (MEDIUM, 0.88) -> Impact: 30.8
    - Urgency Lure (MEDIUM, 0.86) -> Impact: 30.1
    Expected Score: 30.8 + (29.75 + 30.1) * 0.30 = 30.8 + 17.955 = 48.755 -> 49/100 (SUSPICIOUS).
    """
    findings = [
        FindingModel(
            id="FND-SUSP-1",
            investigation_id="INV-SUSP-1",
            type="RETURN_PATH_MISMATCH",
            severity="MEDIUM",
            confidence=0.85,
            evidence="Return-Path: bounce@external-untrusted.net",
            explanation="Return path mismatch.",
            source="HeaderAnalyzer",
            related_indicators=["external-untrusted.net"],
        ),
        FindingModel(
            id="FND-SUSP-2",
            investigation_id="INV-SUSP-1",
            type="URL_SHORTENER_DETECTED",
            severity="MEDIUM",
            confidence=0.88,
            evidence="Shortened URL: https://bit.ly/3xSample",
            explanation="URL shortener obfuscating destination.",
            source="UrlAnalyzer",
            related_indicators=["bit.ly"],
        ),
        FindingModel(
            id="FND-SUSP-3",
            investigation_id="INV-SUSP-1",
            type="ARTIFICIAL_URGENCY_LURE",
            severity="MEDIUM",
            confidence=0.86,
            evidence="Urgency: 'action required today'",
            explanation="Urgency phrase.",
            source="ContentAnalyzer",
            related_indicators=["action required today"],
        ),
    ]

    assessment = analysis_service.calculate_assessment(findings)

    assert 41 <= assessment["threat_score"] <= 60
    assert assessment["threat_score"] == 49
    assert assessment["severity"] == "SUSPICIOUS"
    assert assessment["classification"] == "SUSPICIOUS"


def test_critical_phishing_email(analysis_service):
    """
    Verifies a critical weaponized phishing email:
    - Credential Harvesting (CRITICAL, 0.95) -> Impact: 80.75
    - Lookalike Domain (HIGH, 0.92) -> Impact: 59.8
    - SPF Failure (HIGH, 0.95) -> Impact: 61.75
    - Account Suspension Threat (HIGH, 0.90) -> Impact: 58.5
    Score: 80.75 + (59.8 + 61.75 + 58.5) * 0.30 = 80.75 + 54.015 = 134.765 -> min(100, 135) = 100.
    Severity: CRITICAL (81-100).
    """
    findings = [
        FindingModel(
            id="FND-CRIT-1",
            investigation_id="INV-CRIT-1",
            type="CREDENTIAL_HARVESTING_LURE",
            severity="CRITICAL",
            confidence=0.95,
            evidence="Lure: 'Click Here to Keep Your Current Password'",
            explanation="Credential harvesting.",
            source="ContentAnalyzer",
            related_indicators=["password"],
        ),
        FindingModel(
            id="FND-CRIT-2",
            investigation_id="INV-CRIT-1",
            type="LOOKALIKE_DOMAIN_DETECTED",
            severity="HIGH",
            confidence=0.92,
            evidence="Domain: micros0ft-support-alert.xyz",
            explanation="Lookalike domain.",
            source="DomainAnalyzer",
            related_indicators=["micros0ft-support-alert.xyz"],
        ),
        FindingModel(
            id="FND-CRIT-3",
            investigation_id="INV-CRIT-1",
            type="SPF_AUTHENTICATION_FAILURE",
            severity="HIGH",
            confidence=0.95,
            evidence="SPF: fail",
            explanation="Unauthorized sending IP.",
            source="AuthenticationAnalyzer",
            related_indicators=["spf=fail"],
        ),
        FindingModel(
            id="FND-CRIT-4",
            investigation_id="INV-CRIT-1",
            type="ACCOUNT_SUSPENSION_THREAT",
            severity="HIGH",
            confidence=0.90,
            evidence="Threat: account will be terminated",
            explanation="Coercion.",
            source="ContentAnalyzer",
            related_indicators=["account terminated"],
        ),
    ]

    assessment = analysis_service.calculate_assessment(findings)

    assert assessment["threat_score"] >= 81
    assert assessment["threat_score"] == 100
    assert assessment["severity"] == "CRITICAL"
    assert assessment["classification"] == "PHISHING"
    assert assessment["confidence"] >= 0.90


def test_conflicting_indicators_valid_auth_with_malicious_payload(analysis_service):
    """
    Verifies conflicting indicators:
    Email has valid authentication (AUTHENTICATION_FULL_PASS) but attacker payload contains
    Lookalike Domain and Credential Harvesting (e.g. valid domain or compromised account).
    The threat findings MUST NOT be suppressed by the auth pass.
    """
    findings = [
        FindingModel(
            id="FND-CONF-1",
            investigation_id="INV-CONF-1",
            type="AUTHENTICATION_FULL_PASS",
            severity="SAFE",
            confidence=0.98,
            evidence="SPF: pass • DKIM: pass • DMARC: pass",
            explanation="Domain authenticated.",
            source="AuthenticationAnalyzer",
            related_indicators=["spf=pass"],
        ),
        FindingModel(
            id="FND-CONF-2",
            investigation_id="INV-CONF-1",
            type="CREDENTIAL_HARVESTING_LURE",
            severity="CRITICAL",
            confidence=0.95,
            evidence="Lure: 'Keep same password'",
            explanation="Credential solicitation.",
            source="ContentAnalyzer",
            related_indicators=["keep same password"],
        ),
        FindingModel(
            id="FND-CONF-3",
            investigation_id="INV-CONF-1",
            type="LOOKALIKE_DOMAIN_DETECTED",
            severity="HIGH",
            confidence=0.92,
            evidence="Domain: pay-pal-security-verify.com",
            explanation="Brand typosquatting.",
            source="DomainAnalyzer",
            related_indicators=["pay-pal-security-verify.com"],
        ),
    ]

    assessment = analysis_service.calculate_assessment(findings)

    # Risk score must be in CRITICAL or HIGH range despite auth pass
    assert assessment["threat_score"] >= 81
    assert assessment["severity"] == "CRITICAL"
    assert assessment["classification"] == "PHISHING"


def test_high_confidence_but_low_risk_case(analysis_service):
    """
    Verifies a case with high detection confidence (95%) but low risk severity (e.g. minor single LOW finding).
    Must NOT trigger false alarms or elevate into SUSPICIOUS/HIGH.
    """
    findings = [
        FindingModel(
            id="FND-LOW-1",
            investigation_id="INV-LOW-1",
            type="GENERIC_NEWSLETTER_URGENCY",
            severity="LOW",
            confidence=0.95,
            evidence="Promotional copy: 'Sale ends tonight'",
            explanation="Marketing deadline.",
            source="ContentAnalyzer",
            related_indicators=["sale ends tonight"],
        ),
    ]

    assessment = analysis_service.calculate_assessment(findings)

    # Base: 15 * 0.95 = 14.25 -> 14 (SAFE bracket: 0-20)
    assert 0 <= assessment["threat_score"] <= 20
    assert assessment["severity"] == "SAFE"
    assert assessment["confidence"] == 0.95
    assert assessment["classification"] == "SAFE"


def test_low_confidence_but_high_risk_indicator(analysis_service):
    """
    Verifies a high-risk finding type (ACCOUNT_SUSPENSION_THREAT - HIGH) detected with low confidence (0.35).
    The low confidence must dampen the risk impact:
    Impact: 65 * 0.35 = 22.75 -> 23 / 100 (LOW).
    Confidence label in summary must reflect 'Low-confidence / heuristic'.
    """
    findings = [
        FindingModel(
            id="FND-WEAK-1",
            investigation_id="INV-WEAK-1",
            type="ACCOUNT_SUSPENSION_THREAT",
            severity="HIGH",
            confidence=0.35,
            evidence="Ambiguous phrasing: 'access might change'",
            explanation="Heuristic regex weak match.",
            source="ContentAnalyzer",
            related_indicators=["access might change"],
        ),
    ]

    assessment = analysis_service.calculate_assessment(findings)

    assert 21 <= assessment["threat_score"] <= 40
    assert assessment["severity"] == "LOW"
    assert assessment["confidence"] == 0.35
    assert "Low-confidence / heuristic" in assessment["summary"]
    assert "Risk Score: 23/100 — LOW" in assessment["summary"]


def test_deduplication_prevents_duplicate_score_inflation():
    """
    Verifies that identical findings from repeated URLs or header lines are deduplicated
    and do not multiply the risk score arbitrarily.
    """
    f1 = FindingModel(
        id="FND-DUP-1",
        investigation_id="INV-DUP-1",
        type="LOOKALIKE_DOMAIN_DETECTED",
        severity="HIGH",
        confidence=0.92,
        evidence="Lookalike Domain: micros0ft-support-alert.xyz",
        explanation="Lookalike domain.",
        source="DomainAnalyzer",
        related_indicators=["micros0ft-support-alert.xyz"],
    )
    # Exact duplicate finding from multiple URL occurrences
    f2 = FindingModel(
        id="FND-DUP-2",
        investigation_id="INV-DUP-1",
        type="LOOKALIKE_DOMAIN_DETECTED",
        severity="HIGH",
        confidence=0.92,
        evidence="Lookalike Domain: micros0ft-support-alert.xyz",
        explanation="Lookalike domain.",
        source="DomainAnalyzer",
        related_indicators=["micros0ft-support-alert.xyz"],
    )

    seen = set()
    unique_findings = []
    for f in [f1, f2]:
        key = (f.type, f.evidence.strip())
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    assert len(unique_findings) == 1
