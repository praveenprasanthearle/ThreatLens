import hashlib
import uuid
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.evidence import EvidenceModel
from app.models.audit_log import AuditLogModel
from app.parsers.email_parser import EmailParser
from app.parsers.header_parser import HeaderParser
from app.parsers.url_extractor import UrlExtractor
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.schemas.evidence import EvidenceResponse, EvidenceListResponse
from app.services.analysis_service import AnalysisService


class EvidenceService:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.db = db
        self.evidence_repo = EvidenceRepository(db)
        self.inv_repo = InvestigationRepository(db)
        self.analysis_service = AnalysisService(db)

    async def _verify_investigation_exists(self, investigation_id: str):
        inv = await self.inv_repo.get_by_id(investigation_id)
        if not inv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Investigation {investigation_id} not found.",
            )
        return inv

    async def ingest_eml_file(
        self,
        investigation_id: str,
        filename: str,
        content_bytes: bytes,
        user_id: str,
    ) -> EvidenceResponse:
        file_size = len(content_bytes)
        MAX_UPLOAD_SIZE = 25 * 1024 * 1024  # 25MB maximum RFC 822 email size
        if file_size > MAX_UPLOAD_SIZE:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Evidence file size exceeds maximum permitted threshold of 25MB ({file_size} bytes received).",
            )

        sha256_hash = hashlib.sha256(content_bytes).hexdigest()

        try:
            parsed_data = EmailParser.parse_raw_eml(content_bytes)
            status_val = "PARSED"
        except Exception as e:
            parsed_data = {"error": f"Failed to parse MIME structure: {str(e)}"}
            status_val = "FAILED"

        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        new_evidence = EvidenceModel(
            id=evidence_id,
            investigation_id=investigation_id,
            evidence_type="EML",
            filename=filename,
            file_size=file_size,
            sha256_hash=sha256_hash,
            parsed_data=parsed_data,
            processing_status=status_val,
        )
        saved = await self.evidence_repo.create(new_evidence)

        # Audit log
        audit = AuditLogModel(
            user_id=user_id,
            action="INGEST_EML_EVIDENCE",
            resource_id=evidence_id,
            details={
                "investigation_id": investigation_id,
                "filename": filename,
                "sha256": sha256_hash,
            },
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        # Auto-run threat analysis pipeline for the case
        await self.analysis_service.run_investigation_analysis(investigation_id, user_id=user_id)

        return EvidenceResponse(**saved.model_dump())

    async def ingest_raw_email(
        self,
        investigation_id: str,
        raw_text: str,
        filename: Optional[str],
        user_id: str,
    ) -> EvidenceResponse:
        content_bytes = raw_text.encode('utf-8', errors='replace')
        return await self.ingest_eml_file(
            investigation_id=investigation_id,
            filename=filename or "raw_email_payload.eml",
            content_bytes=content_bytes,
            user_id=user_id,
        )

    async def ingest_headers(
        self,
        investigation_id: str,
        headers_text: str,
        user_id: str,
    ) -> EvidenceResponse:
        await self._verify_investigation_exists(investigation_id)

        content_bytes = headers_text.encode('utf-8', errors='replace')
        sha256_hash = hashlib.sha256(content_bytes).hexdigest()

        # Parse headers
        header_lines = headers_text.splitlines()
        header_dict: Dict[str, str] = {}
        received_list: List[str] = []

        current_header = ""
        current_val = ""

        for line in header_lines:
            if line.startswith((' ', '\t')) and current_header:
                current_val += " " + line.strip()
            elif ':' in line:
                if current_header:
                    if current_header.lower() == 'received':
                        received_list.append(current_val)
                    else:
                        header_dict[current_header.lower()] = current_val
                parts = line.split(':', 1)
                current_header = parts[0].strip()
                current_val = parts[1].strip()
        if current_header:
            if current_header.lower() == 'received':
                received_list.append(current_val)
            else:
                header_dict[current_header.lower()] = current_val

        auth_results = HeaderParser.parse_authentication_results(header_dict)
        received_chain = HeaderParser.parse_received_chain(received_list)
        inconsistencies = HeaderParser.detect_sender_inconsistencies(
            from_email=header_dict.get('from', ''),
            reply_to_email=header_dict.get('reply-to', ''),
            return_path_email=header_dict.get('return-path', ''),
        )

        parsed_data = {
            "sha256_hash": sha256_hash,
            "raw_headers": header_dict,
            "authentication": auth_results,
            "received_chain": received_chain,
            "inconsistencies": inconsistencies,
        }

        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        new_evidence = EvidenceModel(
            id=evidence_id,
            investigation_id=investigation_id,
            evidence_type="HEADERS",
            filename="email_headers_dump.txt",
            file_size=len(content_bytes),
            sha256_hash=sha256_hash,
            parsed_data=parsed_data,
            processing_status="PARSED",
        )
        saved = await self.evidence_repo.create(new_evidence)

        # Audit log
        audit = AuditLogModel(
            user_id=user_id,
            action="INGEST_HEADERS_EVIDENCE",
            resource_id=evidence_id,
            details={"investigation_id": investigation_id, "sha256": sha256_hash},
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        # Auto-run threat analysis pipeline for the case
        await self.analysis_service.run_investigation_analysis(investigation_id, user_id=user_id)

        return EvidenceResponse(**saved.model_dump())

    async def ingest_url(
        self,
        investigation_id: str,
        url_str: str,
        user_id: str,
    ) -> EvidenceResponse:
        await self._verify_investigation_exists(investigation_id)

        content_bytes = url_str.encode('utf-8', errors='replace')
        sha256_hash = hashlib.sha256(content_bytes).hexdigest()

        url_analysis = UrlExtractor.analyze_url(url_str)
        parsed_data = {
            "sha256_hash": sha256_hash,
            "url_analysis": url_analysis,
            "domain": url_analysis.get("domain", ""),
        }

        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        new_evidence = EvidenceModel(
            id=evidence_id,
            investigation_id=investigation_id,
            evidence_type="URL",
            filename=url_analysis.get("domain", "suspicious_url"),
            file_size=len(content_bytes),
            sha256_hash=sha256_hash,
            parsed_data=parsed_data,
            processing_status="PARSED",
        )
        saved = await self.evidence_repo.create(new_evidence)

        # Audit log
        audit = AuditLogModel(
            user_id=user_id,
            action="INGEST_URL_EVIDENCE",
            resource_id=evidence_id,
            details={"investigation_id": investigation_id, "url": url_str},
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        # Auto-run threat analysis pipeline for the case
        await self.analysis_service.run_investigation_analysis(investigation_id, user_id=user_id)

        return EvidenceResponse(**saved.model_dump())

    async def list_evidence(self, investigation_id: str) -> EvidenceListResponse:
        await self._verify_investigation_exists(investigation_id)
        items = await self.evidence_repo.list_by_investigation(investigation_id)
        total = len(items)
        return EvidenceListResponse(
            total=total,
            items=[EvidenceResponse(**i.model_dump()) for i in items],
        )

    async def get_evidence(self, evidence_id: str) -> EvidenceResponse:
        ev = await self.evidence_repo.get_by_id(evidence_id)
        if not ev:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Evidence artifact {evidence_id} not found.",
            )
        return EvidenceResponse(**ev.model_dump())
