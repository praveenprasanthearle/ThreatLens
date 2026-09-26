import re
import uuid
from typing import Any, Dict, List, Tuple
from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel

URGENCY_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'\b(?:immediately|immediate action|urgent|urgently|within \d+ hours?|asap|time[- ]sensitive)\b', re.IGNORECASE), "High-pressure urgency keyword"),
    (re.compile(r'\b(?:final notice|final warning|last chance|action required today|deadline)\b', re.IGNORECASE), "Artificial deadline / ultimatum"),
]

SUSPENSION_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'\b(?:account (?:will be|has been) (?:suspended|locked|terminated|disabled|restricted))\b', re.IGNORECASE), "Threat of account suspension or deactivation"),
    (re.compile(r'\b(?:access (?:revoked|suspended|interrupted)|prevent disconnection|compliance violation)\b', re.IGNORECASE), "Threat of system access loss"),
]

CREDENTIAL_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'\b(?:keep (?:your )?same password|verify (?:your )?password|confirm (?:your )?credentials|re-authenticate)\b', re.IGNORECASE), "Direct solicitation to retain or submit existing login credentials"),
    (re.compile(r'\b(?:update your login|validate your identity|sign in to prevent|login to restore)\b', re.IGNORECASE), "Credential verification landing lure"),
]

FINANCIAL_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'\b(?:wire transfer|bank routing|swift code|remittance|settlement amount|banking details)\b', re.IGNORECASE), "Request or instruction for financial wire transfer"),
    (re.compile(r'\b(?:overdue invoice|outstanding payment|legal collections|final settlement)\b', re.IGNORECASE), "Invoice settlement or payment demand"),
]

SECRECY_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'\b(?:confidential acquisition|keep this (?:strictly )?confidential|do not discuss|handle privately|closed-door)\b', re.IGNORECASE), "Demand for secrecy bypassing normal internal authorization channels"),
]


class ContentAnalyzer(BaseAnalyzer):
    @property
    def name(self) -> str:
        return "ContentAnalyzer"

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        body = parsed_evidence.get('body', {})
        subject = parsed_evidence.get('subject', '')
        plain_text = body.get('plain_text', '')
        html_text = body.get('html', '')
        full_content = f"{subject}\n{plain_text}\n{html_text}"

        if not full_content.strip():
            return findings

        # 1. Urgency & Time-pressure Detection
        urgency_matches = []
        for pat, desc in URGENCY_PATTERNS:
            found = pat.findall(full_content)
            if found:
                urgency_matches.extend(found)
        if urgency_matches:
            snippets = ", ".join(f"'{m}'" for m in set(urgency_matches[:3]))
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="ARTIFICIAL_URGENCY_LURE",
                severity="MEDIUM",
                confidence=0.86,
                evidence=f"Urgency phrases detected: {snippets}",
                explanation="The message employs high-pressure temporal urgency. Attackers create artificial deadlines to induce panic and prevent victims from pausing to verify the authenticity of the request.",
                source=self.name,
                related_indicators=list(set(urgency_matches[:4])),
            ))

        # 2. Account Suspension Threats
        suspension_matches = []
        for pat, desc in SUSPENSION_PATTERNS:
            found = pat.findall(full_content)
            if found:
                suspension_matches.extend(found)
        if suspension_matches:
            snippets = ", ".join(f"'{m}'" for m in set(suspension_matches[:2]))
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="ACCOUNT_SUSPENSION_THREAT",
                severity="HIGH",
                confidence=0.90,
                evidence=f"Suspension language: {snippets}",
                explanation="The message threatens immediate termination or restriction of corporate accounts. This psychological coercion is designed to bypass security skepticism and prompt immediate victim compliance.",
                source=self.name,
                related_indicators=list(set(suspension_matches[:3])),
            ))

        # 3. Credential Harvesting Lures
        cred_matches = []
        for pat, desc in CREDENTIAL_PATTERNS:
            found = pat.findall(full_content)
            if found:
                cred_matches.extend(found)
        if cred_matches:
            snippets = ", ".join(f"'{m}'" for m in set(cred_matches[:2]))
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="CREDENTIAL_HARVESTING_LURE",
                severity="CRITICAL",
                confidence=0.95,
                evidence=f"Credential solicitations: {snippets}",
                explanation="The message attempts to steer the recipient to an authentication checkpoint to input or retain existing corporate passwords. Legitimate providers do not require users to 'keep same password' via email links.",
                source=self.name,
                related_indicators=list(set(cred_matches[:3])),
            ))

        # 4. Financial & Wire Transfer Fraud
        fin_matches = []
        for pat, desc in FINANCIAL_PATTERNS:
            found = pat.findall(full_content)
            if found:
                fin_matches.extend(found)
        if fin_matches:
            snippets = ", ".join(f"'{m}'" for m in set(fin_matches[:2]))
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="FINANCIAL_WIRE_FRAUD_LURE",
                severity="HIGH",
                confidence=0.91,
                evidence=f"Financial transaction terminology: {snippets}",
                explanation="The message contains instructions regarding funds transfer, banking settlements, or urgent invoices. This matches hallmarks of Business Email Compromise (BEC) and invoice redirection fraud.",
                source=self.name,
                related_indicators=list(set(fin_matches[:3])),
            ))

        # 5. Pressure for Secrecy
        sec_matches = []
        for pat, desc in SECRECY_PATTERNS:
            found = pat.findall(full_content)
            if found:
                sec_matches.extend(found)
        if sec_matches:
            snippets = ", ".join(f"'{m}'" for m in set(sec_matches[:2]))
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="SECRECY_PRESSURE_DETECTED",
                severity="HIGH",
                confidence=0.88,
                evidence=f"Secrecy clauses: {snippets}",
                explanation="The sender explicitly commands the recipient not to discuss the transaction with other team members or follow standard accounting channels.",
                source=self.name,
                related_indicators=list(set(sec_matches[:2])),
            ))

        return findings
