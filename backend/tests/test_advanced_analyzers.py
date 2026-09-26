import os
import pytest
from app.parsers.email_parser import EmailParser
from app.parsers.url_extractor import UrlExtractor
from app.services.url_resolution_provider import SafeURLResolutionProvider
from app.analyzers.quishing_analyzer import QuishingAnalyzer
from app.analyzers.attachment_analyzer import AttachmentAnalyzer
from app.analyzers.impersonation_analyzer import ImpersonationAnalyzer
from app.analyzers.url_redirect_analyzer import UrlRedirectAnalyzer
from app.analyzers.auth_analyzer import AuthenticationAnalyzer
from app.analyzers.domain_analyzer import DomainAnalyzer
from app.services.analysis_service import AnalysisService
from mongomock_motor import AsyncMongoMockClient

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), '..', 'samples')


def load_sample(filename: str) -> bytes:
    path = os.path.join(SAMPLES_DIR, filename)
    with open(path, 'rb') as f:
        return f.read()


@pytest.fixture
def mock_db():
    client = AsyncMongoMockClient()
    return client['threatlens_test_advanced']


# 1. Quishing Analyzer Test
def test_quishing_analyzer():
    raw_eml = load_sample('sample_quishing.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = QuishingAnalyzer()
    findings = analyzer.analyze("INV-TEST-001", parsed)
    
    types = [f.type for f in findings]
    assert "QUISHING_DETECTED" in types
    assert "QR_SUSPICIOUS_DESTINATION" in types
    
    quish_fnd = next(f for f in findings if f.type == "QUISHING_DETECTED")
    assert quish_fnd.severity == "HIGH"
    assert quish_fnd.confidence >= 0.90
    assert "microsoft.com.account-verification.xyz" in quish_fnd.evidence


# 2. Office Macro Analyzer Test
def test_macro_document_analyzer():
    raw_eml = load_sample('sample_macro_docm.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = AttachmentAnalyzer()
    findings = analyzer.analyze("INV-TEST-002", parsed)
    
    types = [f.type for f in findings]
    assert "MACRO_ENABLED_DOCUMENT" in types
    
    macro_fnd = next(f for f in findings if f.type == "MACRO_ENABLED_DOCUMENT")
    assert macro_fnd.severity == "HIGH"
    assert "invoice_settlement.docm" in macro_fnd.evidence
    assert macro_fnd.confidence >= 0.90


# 3. Double Extension Analyzer Test
def test_double_extension_analyzer():
    raw_eml = load_sample('sample_double_ext.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = AttachmentAnalyzer()
    findings = analyzer.analyze("INV-TEST-003", parsed)
    
    types = [f.type for f in findings]
    assert "DOUBLE_EXTENSION" in types
    assert "SUSPICIOUS_ATTACHMENT" in types
    
    double_fnd = next(f for f in findings if f.type == "DOUBLE_EXTENSION")
    assert double_fnd.severity == "HIGH"
    assert "Q3_Bonus_Schedule.pdf.exe" in double_fnd.evidence


# 4. Weak DKIM Validation Test
def test_weak_dkim_validation():
    raw_eml = load_sample('sample_weak_dkim.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = AuthenticationAnalyzer()
    findings = analyzer.analyze("INV-TEST-004", parsed)
    
    types = [f.type for f in findings]
    assert "DKIM_WEAK_KEY" in types
    
    weak_fnd = next(f for f in findings if f.type == "DKIM_WEAK_KEY")
    assert weak_fnd.severity == "MEDIUM"
    assert "rsa-sha1" in weak_fnd.evidence


# 5. Lookalike Subdomain Masquerade Test
def test_subdomain_masquerade_analyzer():
    raw_eml = load_sample('sample_lookalike_subdomain.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = DomainAnalyzer()
    findings = analyzer.analyze("INV-TEST-005", parsed)
    
    types = [f.type for f in findings]
    assert "SUBDOMAIN_BRAND_MASQUERADE" in types
    
    masq_fnd = next(f for f in findings if f.type == "SUBDOMAIN_BRAND_MASQUERADE")
    assert masq_fnd.severity == "HIGH"
    assert "Microsoft" in masq_fnd.evidence


# 6. Executive Impersonation Test
def test_executive_impersonation_analyzer():
    raw_eml = load_sample('sample_executive_impersonation.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = ImpersonationAnalyzer()
    findings = analyzer.analyze("INV-TEST-006", parsed)
    
    types = [f.type for f in findings]
    assert "EXECUTIVE_IMPERSONATION" in types
    assert "DISPLAY_NAME_SPOOFING" in types
    assert "POTENTIAL_BEC" in types
    
    exec_fnd = next(f for f in findings if f.type == "EXECUTIVE_IMPERSONATION")
    assert exec_fnd.severity == "HIGH"
    assert "Sarah Jenkins" in exec_fnd.evidence


# 7. BEC Payment Wire Diversion Test
def test_bec_payment_request_analyzer():
    raw_eml = load_sample('sample_bec_payment.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = ImpersonationAnalyzer()
    findings = analyzer.analyze("INV-TEST-007", parsed)
    
    types = [f.type for f in findings]
    assert "FINANCIAL_PAYMENT_REQUEST" in types
    
    pay_fnd = next(f for f in findings if f.type == "FINANCIAL_PAYMENT_REQUEST")
    assert pay_fnd.severity == "HIGH"


# 8. Shortened URL, Open Redirect, and Display Mismatch Test
def test_redirect_and_display_mismatch_analyzer():
    raw_eml = load_sample('sample_shortened_redirect.eml')
    parsed = EmailParser.parse_raw_eml(raw_eml)
    
    analyzer = UrlRedirectAnalyzer()
    findings = analyzer.analyze("INV-TEST-008", parsed)
    
    types = [f.type for f in findings]
    assert "DISPLAY_HREF_MISMATCH" in types
    assert "OPEN_REDIRECT_PARAMETER" in types
    
    disp_fnd = next(f for f in findings if f.type == "DISPLAY_HREF_MISMATCH")
    assert disp_fnd.severity == "HIGH"
    assert "helpdesk.target-corp.com" in disp_fnd.evidence


# 9. Safe URL Resolution Provider Safety Guarantee
def test_safe_url_resolution_provider():
    provider_disabled = SafeURLResolutionProvider(mode="disabled")
    res = provider_disabled.resolve_destination("https://bit.ly/test1234")
    assert res["resolved"] is False
    assert res["redirect_count"] == 0
    assert "disabled" in res["note"]

    # Controlled mock resolution
    provider_mock = SafeURLResolutionProvider(
        mode="controlled",
        mock_redirects={
            "https://bit.ly/test1234": "https://intermediate-hop.com/redir",
            "https://intermediate-hop.com/redir": "https://final-destination.com/login",
        }
    )
    res_mock = provider_mock.resolve_destination("https://bit.ly/test1234")
    assert res_mock["resolved"] is True
    assert res_mock["redirect_count"] == 2
    assert res_mock["final_url"] == "https://final-destination.com/login"


# 10. End-to-End Analysis Pipeline Assessment across All Fixtures
@pytest.mark.asyncio
async def test_full_pipeline_assessments(mock_db):
    service = AnalysisService(mock_db)
    
    samples_and_expected = [
        ("sample_quishing.eml", "PHISHING", 60),
        ("sample_macro_docm.eml", "MALWARE", 60),
        ("sample_double_ext.eml", "MALWARE", 70),
        ("sample_lookalike_subdomain.eml", "PHISHING", 60),
        ("sample_executive_impersonation.eml", "BEC", 70),
        ("sample_bec_payment.eml", "BEC", 60),
        ("sample_shortened_redirect.eml", "PHISHING", 60),
    ]

    for fname, exp_class, min_score in samples_and_expected:
        raw_eml = load_sample(fname)
        parsed = EmailParser.parse_raw_eml(raw_eml)
        findings = service.analyze_evidence_payload(f"INV-{fname}", parsed)
        assessment = service.calculate_assessment(findings)
        
        assert assessment["threat_score"] >= min_score, f"Failed on {fname}: score {assessment['threat_score']} < {min_score}"
        assert assessment["classification"] == exp_class, f"Failed on {fname}: classification {assessment['classification']} != {exp_class}"
        assert assessment["confidence"] >= 0.75
        assert len(assessment["attack_types"]) >= 1
