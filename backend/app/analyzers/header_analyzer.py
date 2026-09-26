import uuid
from typing import Any, Dict, List
from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel


class HeaderAnalyzer(BaseAnalyzer):
    @property
    def name(self) -> str:
        return "HeaderAnalyzer"

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        inconsistencies = parsed_evidence.get('inconsistencies', {})
        sender = parsed_evidence.get('sender', {})
        reply_to = parsed_evidence.get('reply_to', '')
        return_path = parsed_evidence.get('return_path', '')
        from_email = sender.get('email', '')

        # 1. Check Reply-To Mismatch
        if inconsistencies.get('reply_to_mismatch'):
            reply_domain = inconsistencies.get('reply_to_domain', '')
            from_domain = inconsistencies.get('from_domain', '')
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="REPLY_TO_MISMATCH",
                severity="HIGH",
                confidence=0.92,
                evidence=f"From: {from_email} (domain: {from_domain}) vs Reply-To: {reply_to} (domain: {reply_domain})",
                explanation=f"The email instructs replies to be sent to an entirely different domain ('{reply_domain}') than the apparent sender ('{from_domain}'). This is a common tactic in Business Email Compromise (BEC) and phishing to divert victim responses to attacker-controlled infrastructure.",
                source=self.name,
                related_indicators=[from_domain, reply_domain, reply_to],
            ))

        # 2. Check Return-Path Mismatch
        if inconsistencies.get('return_path_mismatch'):
            ret_domain = inconsistencies.get('return_path_domain', '')
            from_domain = inconsistencies.get('from_domain', '')
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="RETURN_PATH_MISMATCH",
                severity="MEDIUM",
                confidence=0.85,
                evidence=f"From: {from_email} vs Return-Path: {return_path}",
                explanation=f"Bounce delivery notifications (Return-Path: '{return_path}') route to a different domain than the sender. While occasionally used by mass email services, mismatched return paths frequently indicate unauthorized sender spoofing.",
                source=self.name,
                related_indicators=[from_domain, ret_domain],
            ))

        return findings
