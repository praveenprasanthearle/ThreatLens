import re
import uuid
from typing import Any, Dict, List, Set, Tuple

from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel

EXECUTIVE_TITLES = [
    r'\b(?:ceo|chief executive officer|cfo|chief financial officer|coo|chief operating officer|cto|chief technology officer|president|vice president|vp|managing director|board member|executive director|founder|general manager)\b',
    r'\b(?:sent from my (?:iphone|ipad|galaxy|mobile device))\b',
]

FINANCE_KEYWORDS = [
    r'\b(?:wire transfer|direct deposit|bank details|bank account|routing number|swift code|iban|account update|invoice settlement|remittance advice|ach transfer|payment instructions)\b',
    r'\b(?:new bank details|updated banking information|divert payment|change account details|vendor banking)\b',
]

IT_ADMIN_TITLES = [
    r'\b(?:it support|helpdesk|service desk|it administrator|sysadmin|system admin|security operations|microsoft 365 admin|office 365 team|m365 support|security team|identity management)\b',
    r'\b(?:password expiring|mfa prompt|reset your password|mailbox storage full|quarantine release|ssl certificate update)\b',
]

AUTHORITY_PRESSURE_PATTERNS = [
    r'\b(?:as per my instruction|acting on behalf of|strictly confidential|keep this strictly confidential|closed door|board approved|do not discuss with anyone|handle this personally)\b',
]

FREEMAIL_DOMAINS = {
    'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com',
    'mail.com', 'protonmail.com', 'proton.me', 'zoho.com', 'yandex.com',
    'aol.com', 'gmx.com', 'tutanota.com', 'fastmail.com'
}


class ImpersonationAnalyzer(BaseAnalyzer):
    """
    Forensic analyzer for Business Email Compromise (BEC), Executive Impersonation,
    Finance / Wire Fraud Lures, and Display-Name Spoofing.
    """

    @property
    def name(self) -> str:
        return "ImpersonationAnalyzer"

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        sender = parsed_evidence.get('sender', {})
        display_name = sender.get('display_name', '').strip()
        from_email = sender.get('email', '').strip()
        from_domain = sender.get('domain', '').strip().lower()
        reply_to = parsed_evidence.get('reply_to', '').strip()
        inconsistencies = parsed_evidence.get('inconsistencies', {})
        reply_to_mismatch = inconsistencies.get('reply_to_mismatch', False)

        body = parsed_evidence.get('body', {})
        plain_text = body.get('plain_text', '')
        html_text = body.get('html', '')
        subject = parsed_evidence.get('subject', '')
        full_content = f"{subject}\n{plain_text}\n{html_text}"

        is_freemail = from_domain in FREEMAIL_DOMAINS

        # 1. Executive Title / VIP Role in Display Name with Freemail or Mismatch
        has_exec_title_in_display = any(re.search(pat, display_name, re.IGNORECASE) for pat in EXECUTIVE_TITLES)
        has_exec_claims_in_body = any(re.search(pat, full_content, re.IGNORECASE) for pat in EXECUTIVE_TITLES)
        has_finance_terms = any(re.search(pat, full_content, re.IGNORECASE) for pat in FINANCE_KEYWORDS)
        has_it_terms = any(re.search(pat, full_content, re.IGNORECASE) for pat in IT_ADMIN_TITLES)
        has_authority_pressure = any(re.search(pat, full_content, re.IGNORECASE) for pat in AUTHORITY_PRESSURE_PATTERNS)

        # 1. Display Name Spoofing with Freemail / External Address
        if display_name and is_freemail:
            # If display name looks like a formal person name or corporate title
            is_suspicious_display = (
                has_exec_title_in_display or
                has_finance_terms or
                len(display_name.split()) >= 2
            )
            if is_suspicious_display:
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="DISPLAY_NAME_SPOOFING",
                    severity="HIGH",
                    confidence=0.91,
                    evidence=f"Display Name: '{display_name}' <{from_email}> (Public Freemail: {from_domain})",
                    explanation=f"Potential display name impersonation detected. The sender presents the display identity '{display_name}' while routing the message through a public webmail domain ({from_domain}). Attackers frequently register free webmail accounts incorporating executive names to deceive employees.",
                    source=self.name,
                    related_indicators=[display_name, from_email, from_domain],
                ))

        # 2. Executive / VIP Impersonation
        if (has_exec_title_in_display or has_exec_claims_in_body) and (is_freemail or reply_to_mismatch or has_authority_pressure):
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="EXECUTIVE_IMPERSONATION",
                severity="HIGH",
                confidence=0.92,
                evidence=f"Sender: '{display_name}' <{from_email}> | Subject: '{subject}' | Freemail: {is_freemail}",
                explanation="Potential executive / leadership impersonation detected. The communication invokes executive authority or executive signature styles while utilizing an external or unaligned mail routing path.",
                source=self.name,
                related_indicators=[display_name, from_email, from_domain],
            ))

        # 3. Financial Wire / Banking Redirection Request
        if has_finance_terms and (is_freemail or reply_to_mismatch or has_authority_pressure or has_exec_claims_in_body):
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="FINANCIAL_PAYMENT_REQUEST",
                severity="HIGH",
                confidence=0.93,
                evidence=f"Financial transaction terminology and wire routing requests in email body (From: {from_email})",
                explanation="Potential Business Email Compromise (BEC) payment diversion detected. The email solicits bank detail modifications, wire transactions, or urgent invoice settlements under unverified sender conditions.",
                source=self.name,
                related_indicators=[from_email, from_domain, reply_to or "none"],
            ))

        # 4. IT Administrator / Support Impersonation
        if has_it_terms and (is_freemail or reply_to_mismatch):
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="IT_ADMIN_IMPERSONATION",
                severity="HIGH",
                confidence=0.90,
                evidence=f"Sender '{display_name}' <{from_email}> claiming IT Administrator / Support role",
                explanation="Potential IT department impersonation detected. The email purports to originate from IT Support or system administrators regarding security resets or account expirations, but originates from an unauthorized external origin.",
                source=self.name,
                related_indicators=[display_name, from_email, from_domain],
            ))

        # 5. Authority Pressure & Secrecy Demands
        if has_authority_pressure:
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="AUTHORITY_PRESSURE_DETECTED",
                severity="MEDIUM",
                confidence=0.87,
                evidence=f"Authority & confidentiality enforcement clauses identified in communication text.",
                explanation="The communication employs strict confidentiality demands and authority pressure, directing the recipient to bypass established internal verification procedures.",
                source=self.name,
                related_indicators=[from_email, from_domain],
            ))

        # 6. Overall Composite Potential BEC Verdict
        if has_finance_terms and (has_exec_title_in_display or has_exec_claims_in_body or reply_to_mismatch) and is_freemail:
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="POTENTIAL_BEC",
                severity="CRITICAL",
                confidence=0.95,
                evidence=f"Multi-vector BEC alignment: Executive Persona + Freemail Origin ({from_domain}) + Financial Transaction Lure",
                explanation="High-risk Business Email Compromise (BEC) scenario identified. The combination of executive persona emulation, free webmail routing, and urgent wire instructions represents a targeted commercial fraud campaign.",
                source=self.name,
                related_indicators=[display_name, from_email, from_domain, reply_to or "none"],
            ))

        return findings
