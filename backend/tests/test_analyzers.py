import os
import pytest
from app.parsers.email_parser import EmailParser
from app.analyzers.auth_analyzer import AuthenticationAnalyzer
from app.analyzers.header_analyzer import HeaderAnalyzer
from app.analyzers.domain_analyzer import DomainAnalyzer
from app.analyzers.content_analyzer import ContentAnalyzer
from app.analyzers.url_analyzer import UrlAnalyzer

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


def test_auth_analyzer_spf_fail():
    analyzer = AuthenticationAnalyzer()
    parsed_evidence = {
        "authentication": {
            "spf": {"status": "fail", "details": "IP 198.51.100.22 not in SPF"},
            "dkim": {"status": "none"},
            "dmarc": {"status": "fail", "details": "DMARC fail"},
        }
    }
    findings = analyzer.analyze("TEST-INV-001", parsed_evidence)
    types = [f.type for f in findings]
    assert "SPF_AUTHENTICATION_FAILURE" in types
    assert "DMARC_POLICY_FAILURE" in types


def test_header_analyzer_inconsistencies():
    analyzer = HeaderAnalyzer()
    parsed_evidence = {
        "sender": {"email": "ceo@legit-corp.com"},
        "reply_to": "attacker@evil-redirect.xyz",
        "return_path": "bounce@untrusted.net",
        "inconsistencies": {
            "reply_to_mismatch": True,
            "reply_to_domain": "evil-redirect.xyz",
            "from_domain": "legit-corp.com",
            "return_path_mismatch": True,
            "return_path_domain": "untrusted.net",
        }
    }
    findings = analyzer.analyze("TEST-INV-002", parsed_evidence)
    types = [f.type for f in findings]
    assert "REPLY_TO_MISMATCH" in types
    assert "RETURN_PATH_MISMATCH" in types


def test_domain_analyzer_lookalike_and_leetspeak():
    analyzer = DomainAnalyzer()
    parsed_evidence = {
        "domains": ["micros0ft-security-auth.com", "pay-pal-verification.net", "legitimate-service.org"],
        "sender": {"domain": "micros0ft-security-auth.com"},
    }
    findings = analyzer.analyze("TEST-INV-003", parsed_evidence)
    assert len(findings) >= 2
    types = [f.type for f in findings]
    assert "LOOKALIKE_DOMAIN_DETECTED" in types


def test_content_analyzer_urgency_and_cred_harvesting():
    analyzer = ContentAnalyzer()
    parsed_evidence = {
        "subject": "URGENT: Final Notice - Verify your password immediately",
        "body": {
            "plain_text": "Your account will be suspended within 24 hours. Sign in to prevent disconnection and keep same password.",
            "html": "",
        }
    }
    findings = analyzer.analyze("TEST-INV-004", parsed_evidence)
    types = [f.type for f in findings]
    assert "ARTIFICIAL_URGENCY_LURE" in types
    assert "ACCOUNT_SUSPENSION_THREAT" in types
    assert "CREDENTIAL_HARVESTING_LURE" in types


def test_url_analyzer_punycode_and_ip():
    analyzer = UrlAnalyzer()
    parsed_evidence = {
        "urls": [
            {
                "normalized_url": "http://198.51.100.77/login.php",
                "domain": "198.51.100.77",
                "is_ip_address": True,
                "is_shortener": False,
                "is_punycode": False,
                "is_suspicious_tld": False,
                "has_userinfo_at": False,
            },
            {
                "normalized_url": "https://xn--appl-43d.com/portal",
                "domain": "xn--appl-43d.com",
                "is_ip_address": False,
                "is_shortener": False,
                "is_punycode": True,
                "is_suspicious_tld": False,
                "has_userinfo_at": False,
            }
        ]
    }
    findings = analyzer.analyze("TEST-INV-005", parsed_evidence)
    types = [f.type for f in findings]
    assert "IP_BASED_URL" in types
    assert "PUNYCODE_HOMOGRAPH_ATTACK" in types
