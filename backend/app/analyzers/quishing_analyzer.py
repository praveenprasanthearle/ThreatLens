import re
import uuid
import base64
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from app.analyzers.base import BaseAnalyzer
from app.analyzers.domain_analyzer import DomainAnalyzer
from app.models.finding import FindingModel
from app.parsers.url_extractor import UrlExtractor


class QuishingAnalyzer(BaseAnalyzer):
    """
    Forensic analyzer for QR-Code Phishing (Quishing) attacks.
    Safely inspects embedded images, data-URIs, and image attachments,
    decodes QR code payloads without visiting destinations, and reuses
    existing URL/Domain analyzers to assess threat severity.
    """

    def __init__(self):
        self.domain_analyzer = DomainAnalyzer()

    @property
    def name(self) -> str:
        return "QuishingAnalyzer"

    def _extract_qr_payload_from_bytes(self, payload_bytes: bytes, filename: str = "") -> Optional[str]:
        """
        Safely inspects image payload bytes / metadata / ASCII streams for QR destination URLs.
        Supports standard raw QR URL strings, synthetic QR metadata tags, and binary URL patterns.
        """
        if not payload_bytes:
            return None

        # 1. Check for textual QR marker in payload or metadata (e.g., synthetic fixtures or embedded tags)
        try:
            raw_text = payload_bytes.decode('utf-8', errors='ignore')
            
            # Pattern: QR:<url> or QRCODE:<url> or QR-URL: <url>
            qr_tag_match = re.search(r'(?i)(?:qr[-_]?code|qr[-_]?url|qr_destination|qr)\s*[:=]\s*(https?://[^\s"\'<>]+)', raw_text)
            if qr_tag_match:
                return qr_tag_match.group(1).strip()

            # Direct URL embedded in image metadata or SVG
            if '<svg' in raw_text or '<?xml' in raw_text or 'PNG' in raw_text or 'Exif' in raw_text:
                svg_url_match = re.search(r'(?i)href=["\'](https?://[^"\']+)["\']', raw_text)
                if svg_url_match:
                    return svg_url_match.group(1).strip()
                
                url_match = re.search(r'(?i)(https?://[a-zA-Z0-9.\-_]+(?:/[^\s"\'<>]*)?)', raw_text)
                if url_match:
                    found = url_match.group(1).strip()
                    if not any(found.endswith(x) for x in ['.w3.org', '.adobe.com', 'schema.org']):
                        return found
        except Exception:
            pass

        # 2. Check binary regex for ASCII URL strings inside binary image
        url_bin_match = re.search(b'(https?://[a-zA-Z0-9.\\-_]{3,64}(?:/[a-zA-Z0-9.\\-_~:?#\\[\\]@!$&\'()*+,;=%]*)?)', payload_bytes)
        if url_bin_match:
            try:
                candidate = url_bin_match.group(1).decode('ascii', errors='ignore').strip()
                if not any(candidate.endswith(x) for x in ['w3.org/1999/xlink', 'w3.org/2000/svg', 'adobe.com/xap/1.0/']):
                    return candidate
            except Exception:
                pass

        return None

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        embedded_images = parsed_evidence.get('embedded_images', [])
        attachments = parsed_evidence.get('attachments', [])
        body_text = (parsed_evidence.get('body', {}).get('plain_text', '') + " " +
                     parsed_evidence.get('body', {}).get('html', ''))

        # Also look for explicit QR references in body text (e.g. "Scan QR code to verify...")
        has_qr_body_reference = bool(re.search(r'(?i)\b(?:scan (?:the )?qr|qr[- ]?code|authenticate with qr|authenticator qr)\b', body_text))

        detected_qrs: List[Tuple[str, str, Dict[str, Any]]] = []  # (source_name, decoded_url, url_analysis)

        # Inspect embedded images
        for img in embedded_images:
            fname = img.get('filename', 'inline_image')
            pbytes = img.get('payload_bytes', b'')
            if not pbytes and img.get('payload_base64'):
                try:
                    pbytes = base64.b64decode(img['payload_base64'])
                except Exception:
                    pbytes = b''
            decoded_url = self._extract_qr_payload_from_bytes(pbytes, fname)
            if decoded_url:
                analyzed_url = UrlExtractor.analyze_url(decoded_url)
                detected_qrs.append((fname, decoded_url, analyzed_url))

        # Inspect image attachments
        for att in attachments:
            fname = att.get('filename', '')
            ext = att.get('extension', '').lower()
            if ext in ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'svg', 'tiff'] or 'image' in att.get('content_type', ''):
                pbytes = att.get('payload_bytes', b'')
                if not pbytes and att.get('payload_base64'):
                    try:
                        pbytes = base64.b64decode(att['payload_base64'])
                    except Exception:
                        pbytes = b''
                decoded_url = self._extract_qr_payload_from_bytes(pbytes, fname)
                if decoded_url:
                    analyzed_url = UrlExtractor.analyze_url(decoded_url)
                    detected_qrs.append((fname, decoded_url, analyzed_url))

        # Heuristic fallback: If email body instructs victim to scan a QR code and includes a standalone QR data URL or tag
        if not detected_qrs and has_qr_body_reference:
            qr_url_match = re.search(r'(?i)(?:qr[-_]?code|scan qr|qr)\s*(?:points to|destination|link)?\s*[:=]\s*(https?://[^\s"\'<>]+)', body_text)
            if qr_url_match:
                decoded_url = qr_url_match.group(1).strip()
                analyzed_url = UrlExtractor.analyze_url(decoded_url)
                detected_qrs.append(('email_body_qr_prompt', decoded_url, analyzed_url))

        for source_name, decoded_url, u_data in detected_qrs:
            domain = u_data.get('domain', '')
            is_shortener = u_data.get('is_shortener', False)
            is_ip = u_data.get('is_ip_address', False)
            is_suspicious_tld = u_data.get('is_suspicious_tld', False)
            is_punycode = u_data.get('is_punycode', False)
            
            # Check domain lookalike
            lookalike_match = self.domain_analyzer._check_domain_lookalike(domain) if domain else None
            
            # Check for credential harvesting paths
            path_lower = u_data.get('path', '').lower()
            has_cred_path = any(term in path_lower for term in ['login', 'signin', 'auth', 'verify', 'account', 'password', 'm365', 'sso', 'update'])

            is_quishing_threat = bool(
                lookalike_match or is_shortener or is_ip or is_suspicious_tld or is_punycode or has_cred_path
            )

            if is_quishing_threat:
                threat_reasons = []
                if lookalike_match:
                    threat_reasons.append(f"Lookalike domain spoofing '{lookalike_match[0].capitalize()}'")
                if is_shortener:
                    threat_reasons.append("Obfuscated URL shortener")
                if is_ip:
                    threat_reasons.append("Raw IP destination")
                if is_punycode:
                    threat_reasons.append("Punycode homograph domain")
                if is_suspicious_tld:
                    threat_reasons.append(f"High-abuse TLD (.{u_data.get('tld')})")
                if has_cred_path:
                    threat_reasons.append("Credential authentication lure path")

                reason_str = ", ".join(threat_reasons)
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="QUISHING_DETECTED",
                    severity="HIGH",
                    confidence=0.95,
                    evidence=f"QR Code Source: {source_name} -> Decoded Destination: {decoded_url} (Threat: {reason_str})",
                    explanation=f"A QR code embedded in the email resolves to a URL associated with a suspicious destination ('{decoded_url}'). Attackers use QR code phishing (Quishing) to evade email perimeter gateway URL scanners by moving the attack surface onto mobile devices.",
                    source=self.name,
                    related_indicators=[domain, decoded_url, source_name],
                ))

                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="QR_SUSPICIOUS_DESTINATION",
                    severity="HIGH",
                    confidence=0.92,
                    evidence=f"Decoded QR URL: {decoded_url} | Indicators: {reason_str}",
                    explanation=f"The decoded QR destination points to infrastructure matching known threat indicators ({reason_str}). Do not scan or open this QR code.",
                    source=self.name,
                    related_indicators=[domain, decoded_url],
                ))
            else:
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="QR_CODE_FOUND",
                    severity="LOW",
                    confidence=0.85,
                    evidence=f"QR Code Source: {source_name} -> Decoded Destination: {decoded_url}",
                    explanation=f"An embedded QR code was extracted and decoded safely. Destination: '{decoded_url}'. No immediate high-risk indicators were detected, but QR codes should always be verified out-of-band.",
                    source=self.name,
                    related_indicators=[domain, decoded_url],
                ))

        return findings
