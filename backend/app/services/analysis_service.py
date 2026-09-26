import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from fastapi import HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.models.finding import FindingModel
from app.models.audit_log import AuditLogModel
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.repositories.finding_repository import FindingRepository

from app.analyzers.auth_analyzer import AuthenticationAnalyzer
from app.analyzers.header_analyzer import HeaderAnalyzer
from app.analyzers.domain_analyzer import DomainAnalyzer
from app.analyzers.content_analyzer import ContentAnalyzer
from app.analyzers.url_analyzer import UrlAnalyzer
from app.analyzers.quishing_analyzer import QuishingAnalyzer
from app.analyzers.attachment_analyzer import AttachmentAnalyzer
from app.analyzers.impersonation_analyzer import ImpersonationAnalyzer
from app.analyzers.url_redirect_analyzer import UrlRedirectAnalyzer

from app.schemas.finding import (
    AnalysisRunResponse,
    FindingResponse,
    IncidentReportResponse,
    MitreAttackMapping,
    RemediationRecommendation,
)


class AnalysisService:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.db = db
        self.evidence_repo = EvidenceRepository(db)
        self.inv_repo = InvestigationRepository(db)
        self.finding_repo = FindingRepository(db)
        
        # Instantiate complete forensic analysis engine pipeline
        self.analyzers = [
            AuthenticationAnalyzer(),
            HeaderAnalyzer(),
            DomainAnalyzer(),
            ContentAnalyzer(),
            UrlAnalyzer(),
            QuishingAnalyzer(),
            AttachmentAnalyzer(),
            ImpersonationAnalyzer(),
            UrlRedirectAnalyzer(),
        ]

    def analyze_evidence_payload(
        self,
        investigation_id: str,
        parsed_evidence: Dict[str, Any],
    ) -> List[FindingModel]:
        """Runs all heuristic engines across a parsed evidence data dictionary."""
        all_findings: List[FindingModel] = []
        for analyzer in self.analyzers:
            try:
                findings = analyzer.analyze(investigation_id, parsed_evidence)
                all_findings.extend(findings)
            except Exception as e:
                # Engine resilience: log and continue
                continue
        return all_findings

    def calculate_assessment(
        self,
        findings: List[FindingModel],
    ) -> Dict[str, Any]:
        """Computes deterministic threat score, 5-tier severity, classification, attack types, and confidence."""
        if not findings:
            return {
                "threat_score": 0,
                "severity": "SAFE",
                "confidence": 0.95,
                "classification": "SAFE",
                "attack_types": [],
                "summary": "No malicious indicators or anomalies were detected in the inspected telemetry (Risk Score: 0/100 — SAFE).",
            }

        SEVERITY_BASE_WEIGHTS = {
            "CRITICAL": 85.0,
            "HIGH": 65.0,
            "MEDIUM": 35.0,
            "LOW": 15.0,
            "SAFE": 0.0,
            "INFO": 0.0,
        }

        type_to_attack_label = {
            # Domain & Identity
            "LOOKALIKE_DOMAIN_DETECTED": "Lookalike Domain Spoofing",
            "SUBDOMAIN_BRAND_MASQUERADE": "Subdomain Brand Masquerade",
            "HOMOGLYPH_DOMAIN_DETECTED": "Homoglyph IDN Spoofing",
            "DISPLAY_NAME_SPOOFING": "Display Name Impersonation",
            "EXECUTIVE_IMPERSONATION": "Executive Leadership Impersonation",
            "IT_ADMIN_IMPERSONATION": "IT Support / Admin Impersonation",
            "AUTHORITY_PRESSURE_DETECTED": "Authority Coercion & Secrecy",
            "POTENTIAL_BEC": "Business Email Compromise (BEC)",
            "FINANCIAL_PAYMENT_REQUEST": "BEC Payment / Wire Diversion",
            
            # Content & Phishing Lures
            "CREDENTIAL_HARVESTING_LURE": "Credential Harvesting Phishing",
            "ACCOUNT_SUSPENSION_THREAT": "Account Suspension Coercion",
            "ARTIFICIAL_URGENCY_LURE": "High-Pressure Urgency Lure",
            "FINANCIAL_WIRE_FRAUD_LURE": "Business Email Compromise (BEC)",
            "SECRECY_PRESSURE_DETECTED": "Executive Impersonation & Secrecy",
            
            # Email Headers & Authentication
            "REPLY_TO_MISMATCH": "Reply-To Redirection",
            "RETURN_PATH_MISMATCH": "Return-Path Inconsistency",
            "SPF_AUTHENTICATION_FAILURE": "SPF Header Forgery",
            "SPF_AUTHENTICATION_SOFTFAIL": "SPF Softfail Alignment",
            "DKIM_SIGNATURE_FAILURE": "DKIM Cryptographic Mismatch",
            "DKIM_WEAK_KEY": "Weak / Deprecated DKIM Key",
            "DKIM_KEY_UNAVAILABLE": "DKIM Signature Unavailable",
            "DKIM_VALID_CONFIGURATION": "Valid DKIM Authentication",
            "DMARC_POLICY_FAILURE": "DMARC Alignment Failure",
            "AUTHENTICATION_FULL_PASS": "Legitimate Auth Alignment",
            
            # URL & Redirects
            "IP_BASED_URL": "Raw IP Phishing Destination",
            "URL_SHORTENER_DETECTED": "Obfuscated URL Shortener",
            "PUNYCODE_HOMOGRAPH_ATTACK": "Punycode Homograph Spoofing",
            "USERINFO_URL_OBFUSCATION": "HTTP Basic Auth URL Obfuscation",
            "SUSPICIOUS_TLD": "High-Abuse TLD Infrastructure",
            "DISPLAY_HREF_MISMATCH": "Hyperlink Display-to-Href Deception",
            "OPEN_REDIRECT_PARAMETER": "Open Redirect Exploitation",
            "ENCODED_URL_PAYLOAD": "Obfuscated Encoded URL Payload",
            "SUSPICIOUS_URL_REDIRECT": "Multi-Hop URL Redirection",
            
            # Quishing & QR Codes
            "QUISHING_DETECTED": "QR-Code Phishing (Quishing)",
            "QR_SUSPICIOUS_DESTINATION": "Weaponized QR Code Payload",
            "QR_CODE_FOUND": "Embedded QR Code Telemetry",
            
            # Weaponized Attachments
            "MACRO_ENABLED_DOCUMENT": "Weaponized Office Macro Document",
            "SUSPICIOUS_ATTACHMENT": "High-Risk Executable Attachment",
            "DOUBLE_EXTENSION": "Double-Extension Evasion",
            "EMBEDDED_OBJECT_DETECTED": "Embedded OLE Payload Object",
        }

        has_auth_pass = False
        active_findings: List[Tuple[float, float, FindingModel]] = []  # (impact, confidence, finding)
        attack_types: List[str] = []

        for f in findings:
            sev = f.severity.upper()
            if f.type in ["AUTHENTICATION_FULL_PASS", "DKIM_VALID_CONFIGURATION"] or sev in ["SAFE", "INFO"]:
                has_auth_pass = True
                continue

            base_w = SEVERITY_BASE_WEIGHTS.get(sev, 15.0)
            conf = max(0.0, min(1.0, float(f.confidence)))
            impact = base_w * conf
            active_findings.append((impact, conf, f))

            label = type_to_attack_label.get(f.type, f.type.replace('_', ' ').title())
            if label not in attack_types:
                attack_types.append(label)

        if not active_findings:
            if has_auth_pass:
                return {
                    "threat_score": 0,
                    "severity": "SAFE",
                    "confidence": 0.98,
                    "classification": "SAFE",
                    "attack_types": [],
                    "summary": "Telemetry analysis completed. Verified legitimate authentication alignment with no active threat indicators (Risk Score: 0/100 — SAFE).",
                }
            return {
                "threat_score": 0,
                "severity": "SAFE",
                "confidence": 0.95,
                "classification": "SAFE",
                "attack_types": [],
                "summary": "No malicious indicators or anomalies were detected in the inspected telemetry (Risk Score: 0/100 — SAFE).",
            }

        # Sort active findings descending by calculated impact
        active_findings.sort(key=lambda x: x[0], reverse=True)

        # Primary anchor is the most severe finding's impact
        primary_anchor = active_findings[0][0]

        # Diminishing corroborating contributions from secondary indicators
        corroboration = sum(item[0] * 0.30 for item in active_findings[1:])
        raw_score = primary_anchor + corroboration
        threat_score = min(100, max(0, round(raw_score)))

        # 5-Tier Severity Mapping (0-20 SAFE, 21-40 LOW, 41-60 SUSPICIOUS, 61-80 HIGH, 81-100 CRITICAL)
        if threat_score >= 81:
            severity = "CRITICAL"
        elif threat_score >= 61:
            severity = "HIGH"
        elif threat_score >= 41:
            severity = "SUSPICIOUS"
        elif threat_score >= 21:
            severity = "LOW"
        else:
            severity = "SAFE"

        # Calculate severity-weighted Detection Confidence
        total_impact = sum(item[0] for item in active_findings)
        if total_impact > 0:
            weighted_conf = sum(item[0] * item[1] for item in active_findings) / total_impact
            confidence = round(max(0.10, min(0.99, weighted_conf)), 2)
        else:
            confidence = 0.90

        # Deterministic Classification
        finding_types = {item[2].type for item in active_findings}
        
        if any(t in finding_types for t in ["MACRO_ENABLED_DOCUMENT", "DOUBLE_EXTENSION", "SUSPICIOUS_ATTACHMENT"]):
            classification = "MALWARE"
        elif any(t in finding_types for t in ["POTENTIAL_BEC", "EXECUTIVE_IMPERSONATION", "FINANCIAL_PAYMENT_REQUEST", "FINANCIAL_WIRE_FRAUD_LURE"]) and (
            any(t in finding_types for t in ["REPLY_TO_MISMATCH", "DISPLAY_NAME_SPOOFING", "LOOKALIKE_DOMAIN_DETECTED"]) or severity in ["HIGH", "CRITICAL"]
        ):
            classification = "BEC"
        elif any(t in finding_types for t in [
            "QUISHING_DETECTED", "QR_SUSPICIOUS_DESTINATION", "CREDENTIAL_HARVESTING_LURE",
            "LOOKALIKE_DOMAIN_DETECTED", "SUBDOMAIN_BRAND_MASQUERADE", "HOMOGLYPH_DOMAIN_DETECTED",
            "PUNYCODE_HOMOGRAPH_ATTACK", "DISPLAY_HREF_MISMATCH", "USERINFO_URL_OBFUSCATION", "IP_BASED_URL"
        ]):
            classification = "PHISHING"
        elif any(t in finding_types for t in ["SPF_AUTHENTICATION_FAILURE", "DKIM_SIGNATURE_FAILURE", "DMARC_POLICY_FAILURE", "REPLY_TO_MISMATCH", "DISPLAY_NAME_SPOOFING"]):
            classification = "SPOOFING"
        elif severity in ["CRITICAL", "HIGH", "SUSPICIOUS"]:
            classification = "SUSPICIOUS"
        elif severity == "LOW":
            classification = "LOW"
        else:
            classification = "SAFE"

        # Coherent Dynamic Synthesis Summary
        if confidence >= 0.85:
            conf_prefix = "High-confidence"
        elif confidence >= 0.60:
            conf_prefix = "Moderate-confidence"
        else:
            conf_prefix = "Low-confidence / heuristic"

        if classification == "MALWARE":
            summary = f"{conf_prefix} weaponized attachment / macro payload detected (Risk Score: {threat_score}/100 — {severity}). Threat components: {', '.join(attack_types[:3])}."
        elif classification == "PHISHING":
            summary = f"{conf_prefix} phishing attack detected (Risk Score: {threat_score}/100 — {severity}). Key indicators: {', '.join(attack_types[:3])}."
        elif classification == "BEC":
            summary = f"{conf_prefix} Business Email Compromise (BEC) wire fraud / executive impersonation detected (Risk Score: {threat_score}/100 — {severity})."
        elif classification == "SPOOFING":
            summary = f"{conf_prefix} sender impersonation and email authentication spoofing detected (Risk Score: {threat_score}/100 — {severity})."
        elif classification == "SUSPICIOUS":
            summary = f"{conf_prefix} suspicious threat indicators identified across headers and payload (Risk Score: {threat_score}/100 — {severity}). Indicators: {', '.join(attack_types[:3])}."
        elif classification == "LOW":
            summary = f"{conf_prefix} low-severity anomalies identified (Risk Score: {threat_score}/100 — {severity}). No weaponized payload detected."
        else:
            summary = f"Telemetry analysis completed. No critical malicious indicators detected (Risk Score: {threat_score}/100 — {severity})."

        return {
            "threat_score": threat_score,
            "severity": severity,
            "confidence": confidence,
            "classification": classification,
            "attack_types": attack_types,
            "summary": summary,
        }

    async def run_investigation_analysis(
        self,
        investigation_id: str,
        user_id: Optional[str] = None,
    ) -> AnalysisRunResponse:
        """Executes full analysis pipeline across all evidence items in an investigation."""
        inv = await self.inv_repo.get_by_id(investigation_id)
        if not inv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Investigation {investigation_id} not found.",
            )

        evidence_items = await self.evidence_repo.list_by_investigation(investigation_id)
        
        # Clear existing findings for this case
        await self.finding_repo.delete_by_investigation(investigation_id)

        all_findings: List[FindingModel] = []
        for ev in evidence_items:
            if ev.parsed_data and isinstance(ev.parsed_data, dict):
                findings = self.analyze_evidence_payload(investigation_id, ev.parsed_data)
                all_findings.extend(findings)

        # Deduplicate findings by (type + evidence snippet)
        unique_findings: List[FindingModel] = []
        seen = set()
        for f in all_findings:
            key = (f.type, f.evidence)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        # Persist findings
        if unique_findings:
            await self.finding_repo.create_many(unique_findings)

        # Calculate composite assessment
        assessment = self.calculate_assessment(unique_findings)

        # Update investigation record
        inv.threat_score = assessment["threat_score"]
        inv.severity = assessment["severity"]
        inv.confidence = assessment["confidence"]
        inv.classification = assessment["classification"]
        inv.attack_types = assessment["attack_types"]
        inv.summary = assessment["summary"]
        inv.evidence_count = len(evidence_items)
        inv.findings_count = len(unique_findings)
        inv.updated_at = datetime.now(timezone.utc)

        await self.db.investigations.update_one(
            {"id": investigation_id},
            {"$set": inv.model_dump(exclude={"id"})},
        )

        # Audit log
        if user_id:
            audit = AuditLogModel(
                user_id=user_id,
                action="RUN_INVESTIGATION_ANALYSIS",
                resource_id=investigation_id,
                details={
                    "threat_score": assessment["threat_score"],
                    "severity": assessment["severity"],
                    "classification": assessment["classification"],
                    "findings_count": len(unique_findings),
                },
            )
            await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        finding_responses = [FindingResponse(**f.model_dump()) for f in unique_findings]

        return AnalysisRunResponse(
            investigation_id=investigation_id,
            threat_score=assessment["threat_score"],
            severity=assessment["severity"],
            confidence=assessment["confidence"],
            classification=assessment["classification"],
            attack_types=assessment["attack_types"],
            findings_count=len(unique_findings),
            findings=finding_responses,
            summary=assessment["summary"],
        )

    async def generate_incident_report(
        self,
        investigation_id: str,
        investigator_name: str = "Forensic Analyst",
    ) -> IncidentReportResponse:
        """Generates comprehensive cryptographic forensic incident audit report."""
        inv = await self.inv_repo.get_by_id(investigation_id)
        if not inv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Investigation {investigation_id} not found.",
            )

        evidence_items = await self.evidence_repo.list_by_investigation(investigation_id)
        findings = await self.finding_repo.list_by_investigation(investigation_id)
        
        # Compile cryptographic hashes
        crypto_hashes = [
            {
                "evidence_id": ev.id,
                "filename": ev.filename or "raw_evidence",
                "evidence_type": ev.evidence_type,
                "sha256": ev.sha256_hash or "N/A",
                "size_bytes": str(ev.file_size or 0),
            }
            for ev in evidence_items
        ]

        # Comprehensive MITRE ATT&CK mappings
        mitre_mappings: List[MitreAttackMapping] = []
        finding_types = {f.type for f in findings}

        if any(t in finding_types for t in ["CREDENTIAL_HARVESTING_LURE", "ACCOUNT_SUSPENSION_THREAT", "DISPLAY_HREF_MISMATCH", "OPEN_REDIRECT_PARAMETER", "ENCODED_URL_PAYLOAD", "SUSPICIOUS_URL_REDIRECT"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1566.002",
                technique_name="Phishing: Spearphishing Link",
                tactic="Initial Access",
                description="Adversary sends targeted emails containing weaponized, redirected, or obfuscated links directing victims to credential harvesting portals.",
            ))
        if any(t in finding_types for t in ["QUISHING_DETECTED", "QR_SUSPICIOUS_DESTINATION"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1566",
                technique_name="Phishing: QR Code (Quishing)",
                tactic="Initial Access",
                description="Adversary embeds weaponized QR codes within email images to bypass mail gateway URL security and transfer interaction to mobile devices.",
            ))
        if any(t in finding_types for t in ["MACRO_ENABLED_DOCUMENT", "DOUBLE_EXTENSION", "SUSPICIOUS_ATTACHMENT", "EMBEDDED_OBJECT_DETECTED"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1566.001",
                technique_name="Phishing: Spearphishing Attachment",
                tactic="Initial Access",
                description="Adversary delivers weaponized macro-enabled documents, double-extension executables, or embedded OLE containers.",
            ))
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1204.002",
                technique_name="User Execution: Malicious File",
                tactic="Execution",
                description="Adversary relies on the user executing a macro script (VBA) or binary payload contained within an email attachment.",
            ))
        if any(t in finding_types for t in ["LOOKALIKE_DOMAIN_DETECTED", "SUBDOMAIN_BRAND_MASQUERADE", "HOMOGLYPH_DOMAIN_DETECTED", "PUNYCODE_HOMOGRAPH_ATTACK"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1584.004",
                technique_name="Compromise Infrastructure: Server / Domain Spoofing",
                tactic="Resource Development",
                description="Adversary registers typo-squatted, homoglyph, punycode, or brand-subdomain masquerade infrastructure to simulate authentic enterprise services.",
            ))
        if any(t in finding_types for t in ["SPF_AUTHENTICATION_FAILURE", "DKIM_SIGNATURE_FAILURE", "DMARC_POLICY_FAILURE", "REPLY_TO_MISMATCH"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1566",
                technique_name="Phishing: Email Header Spoofing",
                tactic="Initial Access",
                description="Adversary manipulates RFC 5322 From, Reply-To, or SMTP envelope addresses to deceive recipients.",
            ))
        if any(t in finding_types for t in ["EXECUTIVE_IMPERSONATION", "DISPLAY_NAME_SPOOFING", "IT_ADMIN_IMPERSONATION"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1656",
                technique_name="Impersonation",
                tactic="Defense Evasion",
                description="Adversary impersonates trusted executive personnel or IT administration to coerce user compliance.",
            ))
        if any(t in finding_types for t in ["FINANCIAL_WIRE_FRAUD_LURE", "FINANCIAL_PAYMENT_REQUEST", "POTENTIAL_BEC", "SECRECY_PRESSURE_DETECTED"]):
            mitre_mappings.append(MitreAttackMapping(
                technique_id="T1565.002",
                technique_name="Data Manipulation: Transmitted Data Manipulation (BEC)",
                tactic="Impact",
                description="Adversary exploits organizational trust to divert wire transactions and compromise commercial bank routing accounts.",
            ))

        # Remediation recommendations
        remediation_plan: List[RemediationRecommendation] = []
        if inv.severity in ["CRITICAL", "HIGH"]:
            remediation_plan.append(RemediationRecommendation(
                priority="URGENT",
                action="Block Sender Domain & Originating IP",
                target="Email Gateway & Perimeter Firewall",
                rationale="Prevent further weaponized lure delivery to corporate inboxes.",
            ))
            if any(t in finding_types for t in ["MACRO_ENABLED_DOCUMENT", "DOUBLE_EXTENSION", "SUSPICIOUS_ATTACHMENT"]):
                remediation_plan.append(RemediationRecommendation(
                    priority="URGENT",
                    action="Isolate Host & Block Attachment Hashes on Endpoint",
                    target="Endpoint Detection & Response (EDR)",
                    rationale="Quarantine suspect hosts and block SHA-256 attachment hashes across all enterprise endpoints.",
                ))
            if any(t in finding_types for t in ["CREDENTIAL_HARVESTING_LURE", "QUISHING_DETECTED", "DISPLAY_HREF_MISMATCH"]):
                remediation_plan.append(RemediationRecommendation(
                    priority="HIGH",
                    action="Force Password Reset & Revoke Active Sessions",
                    target="Identity & Access Management (IdP/SSO)",
                    rationale="Mitigate potential credential compromise for any users who opened destination links or scanned QR codes.",
                ))
            remediation_plan.append(RemediationRecommendation(
                priority="HIGH",
                action="Purge Identical Emails across Enterprise Mailboxes",
                target="Mail Server / Message Trace",
                rationale="Search for message-id and subject matches to neutralize wider targeted campaign.",
            ))
        elif inv.severity == "SUSPICIOUS":
            remediation_plan.append(RemediationRecommendation(
                priority="MEDIUM",
                action="Monitor Inbound Mailflow for Associated IOCs",
                target="SIEM / EDR Telemetry",
                rationale="Track related sender domains and IP addresses for coordinated reconnaissance.",
            ))
        else:
            remediation_plan.append(RemediationRecommendation(
                priority="LOW",
                action="No Perimeter Action Required",
                target="Security Operations",
                rationale="Artifact verified legitimate with valid cryptographic authentication alignment.",
            ))

        return IncidentReportResponse(
            investigation_id=inv.id,
            title=inv.title,
            generated_at=datetime.now(timezone.utc),
            investigator=investigator_name,
            status=inv.status,
            threat_score=inv.threat_score,
            severity=inv.severity,
            confidence=inv.confidence,
            classification=inv.classification,
            attack_types=inv.attack_types,
            summary=inv.summary or "Forensic incident investigation.",
            evidence_count=len(evidence_items),
            findings_count=len(findings),
            cryptographic_hashes=crypto_hashes,
            findings=[FindingResponse(**f.model_dump()) for f in findings],
            mitre_mappings=mitre_mappings,
            remediation_plan=remediation_plan,
        )
