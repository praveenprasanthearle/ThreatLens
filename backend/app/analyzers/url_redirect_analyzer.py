import uuid
from typing import Any, Dict, List, Optional
from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel
from app.services.url_resolution_provider import SafeURLResolutionProvider


class UrlRedirectAnalyzer(BaseAnalyzer):
    """
    Forensic analyzer for URL redirects, shorteners, open redirect parameters,
    encoded payload destinations, and HTML display vs href anchor mismatches.
    """

    def __init__(self, resolution_provider: Optional[SafeURLResolutionProvider] = None):
        self.provider = resolution_provider or SafeURLResolutionProvider(mode="disabled")

    @property
    def name(self) -> str:
        return "UrlRedirectAnalyzer"

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        urls = parsed_evidence.get('urls', [])

        for u in urls:
            normalized_url = u.get('normalized_url', '')
            original_url = u.get('original_url', normalized_url)
            domain = u.get('domain', '')

            # 1. HTML Display vs Href Mismatch (Phishing deception)
            display_mismatch = u.get('display_mismatch')
            if display_mismatch:
                vis_host = display_mismatch.get('visible_host', '')
                href_host = display_mismatch.get('href_host', '')
                disp_text = display_mismatch.get('display_text', '')
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="DISPLAY_HREF_MISMATCH",
                    severity="HIGH",
                    confidence=0.94,
                    evidence=f"Visible Text: '{disp_text}' ({vis_host}) -> Destination: {normalized_url} ({href_host})",
                    explanation=f"The email displays a link appearing to lead to '{vis_host}', but the actual HTML hyperlink destination navigates victims to an entirely different host ('{href_host}'). This is a severe deceptive tactic characteristic of spearphishing and credential harvesting.",
                    source=self.name,
                    related_indicators=[vis_host, href_host, normalized_url],
                ))

            # 2. Open Redirect Parameter
            if u.get('has_open_redirect_param') and not u.get('encoded_url_payload'):
                target = u.get('open_redirect_target', '')
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="OPEN_REDIRECT_PARAMETER",
                    severity="MEDIUM",
                    confidence=0.89,
                    evidence=f"Open Redirect in URL: {normalized_url} (Forward Target: '{target}')",
                    explanation=f"The URL on domain '{domain}' contains explicit forwarding/redirection parameters steering visitors toward '{target}'. Attackers abuse legitimate domain redirectors to bypass email security filters.",
                    source=self.name,
                    related_indicators=[domain, target or normalized_url],
                ))

            # 3. Base64 / Hex Encoded URL Payload
            if u.get('encoded_url_payload'):
                decoded_target = u.get('encoded_url_payload', '')
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="ENCODED_URL_PAYLOAD",
                    severity="HIGH",
                    confidence=0.92,
                    evidence=f"Encoded destination in {normalized_url} -> Decoded: '{decoded_target}'",
                    explanation=f"The URL hides a secondary landing target ('{decoded_target}') using Base64/Hex parameter encoding to evade static URL reputation filters.",
                    source=self.name,
                    related_indicators=[domain, decoded_target],
                ))

            # 4. Sandboxed Controlled Resolution Chain (if provider is configured with mocks or active sandbox)
            if self.provider and not self.provider.is_safe_mode() or (self.provider and self.provider.mode in ["controlled", "sandbox"]):
                res = self.provider.resolve_destination(normalized_url)
                if res.get('resolved') and res.get('redirect_count', 0) > 0:
                    final_url = res.get('final_url', '')
                    findings.append(FindingModel(
                        id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                        investigation_id=investigation_id,
                        type="SUSPICIOUS_URL_REDIRECT",
                        severity="HIGH",
                        confidence=0.90,
                        evidence=f"Redirect chain ({res.get('redirect_count')} hops): {normalized_url} -> {final_url}",
                        explanation=f"Controlled URL resolution identified a {res.get('redirect_count')}-hop redirection path terminating at '{final_url}'.",
                        source=self.name,
                        related_indicators=[normalized_url, final_url],
                    ))

        return findings
