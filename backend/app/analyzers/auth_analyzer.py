import uuid
from typing import Any, Dict, List
from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel


class AuthenticationAnalyzer(BaseAnalyzer):
    @property
    def name(self) -> str:
        return "AuthenticationAnalyzer"

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        auth = parsed_evidence.get('authentication', {})
        spf = auth.get('spf', {})
        dkim = auth.get('dkim', {})
        dmarc = auth.get('dmarc', {})

        spf_status = spf.get('status', 'none').lower()
        dkim_status = dkim.get('status', 'none').lower()
        dmarc_status = dmarc.get('status', 'none').lower()

        # 1. SPF Analysis
        if spf_status == 'fail':
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="SPF_AUTHENTICATION_FAILURE",
                severity="HIGH",
                confidence=0.95,
                evidence=f"SPF Result: fail. Details: {spf.get('details', 'Sending IP is not authorized in SPF DNS record')}",
                explanation="The originating mail server IP address was explicitly rejected by the sender domain's published SPF policy. This indicates that the message was sent from an unauthorized server attempting to impersonate the sender domain.",
                source=self.name,
                related_indicators=[f"spf={spf_status}"],
            ))
        elif spf_status == 'softfail':
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="SPF_AUTHENTICATION_SOFTFAIL",
                severity="MEDIUM",
                confidence=0.85,
                evidence=f"SPF Result: softfail (~all). Details: {spf.get('details', '')}",
                explanation="The sending IP is not recognized as an authorized sender under the domain's SPF record, resulting in a softfail verdict.",
                source=self.name,
                related_indicators=[f"spf={spf_status}"],
            ))

        # 2. DKIM Signature & Key Analysis
        dkim_algo = dkim.get('algorithm', '').lower()
        dkim_selector = dkim.get('selector', '')
        dkim_domain = dkim.get('domain', '')
        dkim_key_len = dkim.get('key_length')

        if dkim_status == 'fail':
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="DKIM_SIGNATURE_FAILURE",
                severity="HIGH",
                confidence=0.90,
                evidence=f"DKIM Result: fail. Domain: {dkim_domain or 'N/A'} Selector: {dkim_selector or 'N/A'}",
                explanation="The cryptographic DKIM signature failed verification, meaning the message body or headers may have been modified in transit, or the key signature is invalid.",
                source=self.name,
                related_indicators=[f"dkim={dkim_status}", dkim_domain or 'unknown'],
            ))
        elif dkim_status == 'none' and not dkim_domain:
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="DKIM_KEY_UNAVAILABLE",
                severity="INFO",
                confidence=0.80,
                evidence="No DKIM-Signature header or DNS public key was provided in message telemetry.",
                explanation="DKIM signature information was unavailable. The originating domain did not provide cryptographic header signatures for transit validation.",
                source=self.name,
                related_indicators=["dkim=none"],
            ))

        # Check for weak or deprecated DKIM algorithms / key lengths
        if dkim_algo and ('sha1' in dkim_algo or (dkim_key_len and dkim_key_len < 1024)):
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="DKIM_WEAK_KEY",
                severity="MEDIUM",
                confidence=0.85,
                evidence=f"DKIM Signature Algorithm: {dkim_algo} | Selector: {dkim_selector or 'default'} (Domain: {dkim_domain})",
                explanation=f"The DKIM configuration uses a deprecated or cryptographically weak algorithm ('{dkim_algo}'). RFC 8301 mandates phasing out RSA-SHA1 signatures due to collision vulnerabilities. This is an authentication hygiene issue.",
                source=self.name,
                related_indicators=[dkim_algo, dkim_domain or "unknown"],
            ))
        elif dkim_status == 'pass' and dkim_algo in ['rsa-sha256', 'ed25519-sha256']:
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="DKIM_VALID_CONFIGURATION",
                severity="SAFE",
                confidence=0.95,
                evidence=f"DKIM Configuration: Algorithm: {dkim_algo} • Selector: {dkim_selector} • Domain: {dkim_domain}",
                explanation="DKIM signature verified successfully using a robust cryptographic algorithm and valid DNS public key alignment.",
                source=self.name,
                related_indicators=[f"dkim={dkim_algo}", dkim_domain or "valid"],
            ))

        # 3. DMARC Analysis
        if dmarc_status == 'fail':
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="DMARC_POLICY_FAILURE",
                severity="HIGH",
                confidence=0.93,
                evidence=f"DMARC Result: fail. Details: {dmarc.get('details', 'DMARC alignment check failed')}",
                explanation="The email failed DMARC policy alignment between the RFC 5322 From domain and the SPF/DKIM authenticated domains, indicating an unauthenticated or spoofed sender address.",
                source=self.name,
                related_indicators=[f"dmarc={dmarc_status}"],
            ))

        # 4. Valid Authentication Alignment
        if spf.get('passed') and dkim.get('passed') and dmarc.get('passed'):
            findings.append(FindingModel(
                id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                investigation_id=investigation_id,
                type="AUTHENTICATION_FULL_PASS",
                severity="SAFE",
                confidence=0.98,
                evidence="SPF: pass • DKIM: pass • DMARC: pass",
                explanation="All cryptographic and DNS email authentication mechanisms (SPF, DKIM, and DMARC) passed and are properly aligned with the sender domain.",
                source=self.name,
                related_indicators=["spf=pass", "dkim=pass", "dmarc=pass"],
            ))

        return findings
