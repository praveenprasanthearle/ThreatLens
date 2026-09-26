import uuid
from typing import Any, Dict, List
from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel


class UrlAnalyzer(BaseAnalyzer):
    @property
    def name(self) -> str:
        return "UrlAnalyzer"

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        urls = parsed_evidence.get('urls', [])

        for u in urls:
            normalized_url = u.get('normalized_url', '')
            domain = u.get('domain', '')

            # 1. IP-Based URL
            if u.get('is_ip_address'):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="IP_BASED_URL",
                    severity="HIGH",
                    confidence=0.94,
                    evidence=f"Raw IP Destination: {normalized_url}",
                    explanation=f"The link points directly to a raw numerical IP address ('{domain}') rather than a registered domain name. Legitimate services virtually never use raw IP URLs in customer emails, which is a classic indicator of malicious command-and-control or unindexed phishing kits.",
                    source=self.name,
                    related_indicators=[domain, normalized_url],
                ))

            # 2. URL Shortener
            if u.get('is_shortener'):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="URL_SHORTENER_DETECTED",
                    severity="MEDIUM",
                    confidence=0.88,
                    evidence=f"Shortened URL: {normalized_url}",
                    explanation=f"The email contains a shortened URL hosted on '{domain}'. URL shorteners obfuscate the ultimate landing page destination to bypass email perimeter gateways.",
                    source=self.name,
                    related_indicators=[domain, normalized_url],
                ))

            # 3. Punycode / IDN Homograph
            if u.get('is_punycode'):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="PUNYCODE_HOMOGRAPH_ATTACK",
                    severity="HIGH",
                    confidence=0.96,
                    evidence=f"Punycode Domain: {domain} in {normalized_url}",
                    explanation=f"The domain '{domain}' uses Internationalized Domain Name (Punycode) character encoding. Attackers use lookalike Cyrillic/Greek characters that appear visually identical to Latin letters to execute undetectable homograph spoofing attacks.",
                    source=self.name,
                    related_indicators=[domain, normalized_url],
                ))

            # 4. Suspicious TLD
            if u.get('is_suspicious_tld'):
                tld = u.get('tld', '')
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="SUSPICIOUS_TLD",
                    severity="MEDIUM",
                    confidence=0.78,
                    evidence=f"Top-Level Domain: .{tld} ({domain})",
                    explanation=f"The destination URL uses a high-abuse Top-Level Domain (.{tld}) statistically correlated with high volume spam, temporary phishing hosting, and credential harvesting infrastructure.",
                    source=self.name,
                    related_indicators=[domain, f".{tld}"],
                ))

            # 5. Userinfo in URL (@ symbol)
            if u.get('has_userinfo_at'):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="USERINFO_URL_OBFUSCATION",
                    severity="HIGH",
                    confidence=0.92,
                    evidence=f"Embedded @ in URL: {normalized_url}",
                    explanation="The URL contains an '@' character before the host authority. Web browsers ignore everything preceding '@' as HTTP basic auth userinfo, allowing attackers to display a trusted brand in front of the '@' while directing victims to the malicious host following it.",
                    source=self.name,
                    related_indicators=[domain, normalized_url],
                ))

        return findings
