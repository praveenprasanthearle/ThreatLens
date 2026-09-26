import hashlib
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, File, UploadFile, status
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import get_db, get_current_user
from app.models.user import UserModel
from app.models.investigation import InvestigationModel
from app.models.evidence import EvidenceModel
from app.models.finding import FindingModel
from app.models.audit_log import AuditLogModel
from app.parsers.email_parser import EmailParser
from app.parsers.header_parser import HeaderParser
from app.parsers.url_extractor import UrlExtractor
from app.repositories.investigation_repository import InvestigationRepository
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.finding_repository import FindingRepository
from app.services.analysis_service import AnalysisService
from app.schemas.finding import (
    QuickScanRequest,
    QuickScanResponse,
    FindingResponse,
    PromoteScanRequest,
)
from app.schemas.investigation import InvestigationResponse

router = APIRouter(prefix="/scanner", tags=["Threat Scanner"])


@router.post("/quick-scan", response_model=QuickScanResponse)
async def execute_quick_scan(
    payload: QuickScanRequest,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Performs real-time forensic scanning of raw email text, headers, or suspicious URLs."""
    service = AnalysisService(db)
    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
    raw_content = payload.content.strip()
    content_bytes = raw_content.encode("utf-8", errors="replace")
    sha256_hash = hashlib.sha256(content_bytes).hexdigest()

    if payload.scan_type.upper() == "URL":
        url_analysis = UrlExtractor.analyze_url(raw_content)
        parsed_data = {
            "sha256_hash": sha256_hash,
            "url_analysis": url_analysis,
            "domain": url_analysis.get("domain", ""),
            "urls": [url_analysis],
            "domains": [url_analysis.get("domain", "")] if url_analysis.get("domain") else [],
        }
    elif payload.scan_type.upper() == "HEADERS":
        header_lines = raw_content.splitlines()
        header_dict: Dict[str, str] = {}
        received_list: List[str] = []
        current_header = ""
        current_val = ""

        for line in header_lines:
            if line.startswith((" ", "\t")) and current_header:
                current_val += " " + line.strip()
            elif ":" in line:
                if current_header:
                    if current_header.lower() == "received":
                        received_list.append(current_val)
                    else:
                        header_dict[current_header.lower()] = current_val
                parts = line.split(":", 1)
                current_header = parts[0].strip()
                current_val = parts[1].strip()
        if current_header:
            if current_header.lower() == "received":
                received_list.append(current_val)
            else:
                header_dict[current_header.lower()] = current_val

        auth_results = HeaderParser.parse_authentication_results(header_dict)
        received_chain = HeaderParser.parse_received_chain(received_list)
        inconsistencies = HeaderParser.detect_sender_inconsistencies(
            from_email=header_dict.get("from", ""),
            reply_to_email=header_dict.get("reply-to", ""),
            return_path_email=header_dict.get("return-path", ""),
        )
        parsed_data = {
            "sha256_hash": sha256_hash,
            "raw_headers": header_dict,
            "authentication": auth_results,
            "received_chain": received_chain,
            "inconsistencies": inconsistencies,
            "sender": {"email": header_dict.get("from", ""), "domain": header_dict.get("from", "").split("@")[-1] if "@" in header_dict.get("from", "") else ""},
            "reply_to": header_dict.get("reply-to", ""),
            "return_path": header_dict.get("return-path", ""),
            "domains": [header_dict.get("from", "").split("@")[-1]] if "@" in header_dict.get("from", "") else [],
            "urls": [],
        }
    else:
        # Default: Full RFC 822 EML parser
        try:
            parsed_data = EmailParser.parse_raw_eml(content_bytes)
        except Exception as e:
            parsed_data = {"error": f"MIME parse exception: {str(e)}", "sha256_hash": sha256_hash}

    # Run analyzers
    findings = service.analyze_evidence_payload(scan_id, parsed_data)
    assessment = service.calculate_assessment(findings)

    return QuickScanResponse(
        scan_id=scan_id,
        scan_type=payload.scan_type.upper(),
        sha256_hash=sha256_hash,
        threat_score=assessment["threat_score"],
        severity=assessment["severity"],
        confidence=assessment["confidence"],
        classification=assessment["classification"],
        attack_types=assessment["attack_types"],
        findings=[FindingResponse(**f.model_dump()) for f in findings],
        summary=assessment["summary"],
        parsed_evidence=parsed_data,
    )


@router.post("/quick-scan/upload", response_model=QuickScanResponse)
async def execute_quick_scan_file(
    file: UploadFile = File(...),
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Upload a .eml file for instant forensic scanning."""
    service = AnalysisService(db)
    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
    content_bytes = await file.read()
    sha256_hash = hashlib.sha256(content_bytes).hexdigest()

    try:
        parsed_data = EmailParser.parse_raw_eml(content_bytes)
    except Exception as e:
        parsed_data = {"error": f"MIME parse exception: {str(e)}", "sha256_hash": sha256_hash}

    findings = service.analyze_evidence_payload(scan_id, parsed_data)
    assessment = service.calculate_assessment(findings)

    return QuickScanResponse(
        scan_id=scan_id,
        scan_type="EML_FILE",
        sha256_hash=sha256_hash,
        threat_score=assessment["threat_score"],
        severity=assessment["severity"],
        confidence=assessment["confidence"],
        classification=assessment["classification"],
        attack_types=assessment["attack_types"],
        findings=[FindingResponse(**f.model_dump()) for f in findings],
        summary=assessment["summary"],
        parsed_evidence=parsed_data,
    )


@router.post("/promote", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
async def promote_quick_scan_to_case(
    payload: PromoteScanRequest,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Promotes an ephemeral Quick Scan result into a persistent forensic Investigation Case."""
    inv_repo = InvestigationRepository(db)
    evidence_repo = EvidenceRepository(db)
    finding_repo = FindingRepository(db)

    inv_id = await inv_repo.get_next_investigation_id()
    title = payload.title or f"Forensic Scan: {payload.classification} Incident ({payload.scan_id})"

    # 1. Create Investigation Case
    new_inv = InvestigationModel(
        id=inv_id,
        title=title,
        user_id=current_user.id or "",
        status="OPEN",
        threat_score=payload.threat_score,
        severity=payload.severity,
        confidence=payload.confidence,
        classification=payload.classification,
        attack_types=payload.attack_types,
        summary=payload.summary or f"Case promoted from Quick Scan {payload.scan_id}.",
        evidence_count=1,
        findings_count=len(payload.findings),
    )
    saved_inv = await inv_repo.create(new_inv)

    # 2. Persist Evidence Artifact
    ev_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
    new_ev = EvidenceModel(
        id=ev_id,
        investigation_id=inv_id,
        evidence_type="EML" if "sender" in payload.parsed_evidence else "TELEMETRY",
        filename=payload.parsed_evidence.get("subject") or f"{payload.scan_id}_payload",
        file_size=payload.parsed_evidence.get("raw_size_bytes", 0),
        sha256_hash=payload.parsed_evidence.get("sha256_hash", ""),
        parsed_data=payload.parsed_evidence,
        processing_status="PARSED",
    )
    await evidence_repo.create(new_ev)

    # 3. Persist Associated Findings
    finding_models: List[FindingModel] = []
    for f in payload.findings:
        finding_models.append(FindingModel(
            id=f.get("id") or f"FND-{uuid.uuid4().hex[:8].upper()}",
            investigation_id=inv_id,
            type=f.get("type", "UNKNOWN"),
            severity=f.get("severity", "LOW"),
            confidence=f.get("confidence", 0.8),
            evidence=f.get("evidence", ""),
            explanation=f.get("explanation", ""),
            source=f.get("source", "ThreatScanner"),
            related_indicators=f.get("related_indicators", []),
        ))
    if finding_models:
        await finding_repo.create_many(finding_models)

    # 4. Record Audit Log
    audit = AuditLogModel(
        user_id=current_user.id or "",
        action="PROMOTE_QUICK_SCAN",
        resource_id=inv_id,
        details={"scan_id": payload.scan_id, "findings_count": len(finding_models)},
    )
    await db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

    return InvestigationResponse(**saved_inv.model_dump())
