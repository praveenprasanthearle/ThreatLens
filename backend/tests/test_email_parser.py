import os
import pytest
from app.parsers.email_parser import EmailParser
from app.parsers.url_extractor import UrlExtractor
from app.parsers.header_parser import HeaderParser

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


def read_sample(filename: str) -> bytes:
    filepath = os.path.join(SAMPLES_DIR, filename)
    with open(filepath, "rb") as f:
        return f.read()


def test_parse_safe_sample():
    raw = read_sample("safe.eml")
    data = EmailParser.parse_raw_eml(raw)

    assert data["sender"]["email"] == "security@trusted-corp.com"
    assert data["sender"]["domain"] == "trusted-corp.com"
    assert data["authentication"]["spf"]["passed"] is True
    assert data["authentication"]["dkim"]["passed"] is True
    assert data["authentication"]["dmarc"]["passed"] is True
    assert data["inconsistencies"]["has_inconsistency"] is False
    assert len(data["received_chain"]) == 1
    assert data["received_chain"][0]["ip"] == "198.51.100.10"
    assert "https://trusted-corp.com/security/quarterly-report-2026" in [u["normalized_url"] for u in data["urls"]]


def test_parse_phishing_sample():
    raw = read_sample("phishing.eml")
    data = EmailParser.parse_raw_eml(raw)

    assert data["sender"]["email"] == "admin@micros0ft-support-alert.xyz"
    assert data["sender"]["domain"] == "micros0ft-support-alert.xyz"
    assert data["authentication"]["spf"]["passed"] is False
    assert data["authentication"]["spf"]["status"] == "fail"
    assert data["inconsistencies"]["reply_to_mismatch"] is True
    assert data["inconsistencies"]["reply_to_domain"] == "suspicious-portal.top"
    
    # URL extraction check
    url_domains = [u["domain"] for u in data["urls"]]
    assert "secure-login-micros0ft.xyz" in url_domains
    # Originating IP check
    assert data["originating_ip"] == "203.0.113.88"


def test_parse_bec_sample():
    raw = read_sample("bec.eml")
    data = EmailParser.parse_raw_eml(raw)

    assert "Robert Vance" in data["sender"]["display_name"]
    assert data["inconsistencies"]["reply_to_mismatch"] is True
    assert data["inconsistencies"]["reply_to_domain"] == "offshore-exec-mail.work"
    assert data["authentication"]["spf"]["status"] == "softfail"
    assert data["originating_ip"] == "192.0.2.77"


def test_parse_suspicious_link_sample():
    raw = read_sample("suspicious-link.eml")
    data = EmailParser.parse_raw_eml(raw)

    urls = data["urls"]
    ip_urls = [u for u in urls if u["is_ip_address"]]
    shortener_urls = [u for u in urls if u["is_shortener"]]

    assert len(ip_urls) >= 1
    assert ip_urls[0]["domain"] == "198.51.100.44"
    assert len(shortener_urls) >= 1
    assert shortener_urls[0]["domain"] == "bit.ly"


def test_parse_attachment_risk_sample():
    raw = read_sample("attachment-risk.eml")
    data = EmailParser.parse_raw_eml(raw)

    assert len(data["attachments"]) == 1
    att = data["attachments"][0]
    assert att["filename"] == "Overdue_Invoice_March2026.pdf.exe"
    assert att["extension"] == "exe"
    assert att["is_dangerous_type"] is True
    assert att["has_double_extension"] is True
    assert len(att["sha256_hash"]) == 64
