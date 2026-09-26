from typing import Optional
from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.api.deps import get_db, get_current_user
from app.models.user import UserModel
from app.schemas.investigation import (
    InvestigationCreate,
    InvestigationResponse,
    InvestigationListResponse,
)
from app.schemas.evidence import (
    RawEmailEvidenceInput,
    HeadersEvidenceInput,
    UrlEvidenceInput,
    EvidenceResponse,
    EvidenceListResponse,
)
from app.schemas.finding import (
    AnalysisRunResponse,
    FindingListResponse,
    FindingResponse,
    IncidentReportResponse,
)
from app.services.investigation_service import InvestigationService
from app.services.evidence_service import EvidenceService
from app.services.analysis_service import AnalysisService
from app.repositories.finding_repository import FindingRepository

router = APIRouter(prefix="/investigations", tags=["Investigations"])


@router.post("", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
async def create_investigation(
    payload: InvestigationCreate,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Create a new forensic investigation record."""
    service = InvestigationService(db)
    return await service.create_investigation(user_id=current_user.id or "", payload=payload)


@router.get("", response_model=InvestigationListResponse)
async def list_investigations(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """List investigations for the active workspace."""
    service = InvestigationService(db)
    return await service.list_investigations(
        user_id=current_user.id,
        skip=skip,
        limit=limit,
        status_filter=status_filter,
    )


@router.get("/{investigation_id}", response_model=InvestigationResponse)
async def get_investigation(
    investigation_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Fetch details of a specific investigation."""
    service = InvestigationService(db)
    return await service.get_investigation(investigation_id=investigation_id, user_id=current_user.id)


@router.delete("/{investigation_id}", status_code=status.HTTP_200_OK)
async def delete_investigation(
    investigation_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Delete an investigation and purge associated evidence and forensic data."""
    service = InvestigationService(db)
    await service.delete_investigation(investigation_id=investigation_id, user_id=current_user.id or "")
    return {"message": f"Investigation {investigation_id} and all related forensic data successfully purged."}


# ==========================================
# EVIDENCE INGESTION & FORENSICS ENDPOINTS
# ==========================================

@router.post("/{investigation_id}/evidence/upload", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def upload_eml_evidence(
    investigation_id: str,
    file: UploadFile = File(...),
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Upload and parse a .eml email evidence file."""
    content_bytes = await file.read()
    service = EvidenceService(db)
    return await service.ingest_eml_file(
        investigation_id=investigation_id,
        filename=file.filename or "uploaded_evidence.eml",
        content_bytes=content_bytes,
        user_id=current_user.id or "",
    )


@router.post("/{investigation_id}/evidence/raw-email", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def submit_raw_email_evidence(
    investigation_id: str,
    payload: RawEmailEvidenceInput,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Submit raw RFC 822 email text for MIME parsing and forensic extraction."""
    service = EvidenceService(db)
    return await service.ingest_raw_email(
        investigation_id=investigation_id,
        raw_text=payload.raw_content,
        filename=payload.filename,
        user_id=current_user.id or "",
    )


@router.post("/{investigation_id}/evidence/headers", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def submit_headers_evidence(
    investigation_id: str,
    payload: HeadersEvidenceInput,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Submit raw email headers for SPF/DKIM/DMARC and received hop chain analysis."""
    service = EvidenceService(db)
    return await service.ingest_headers(
        investigation_id=investigation_id,
        headers_text=payload.headers_text,
        user_id=current_user.id or "",
    )


@router.post("/{investigation_id}/evidence/url", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def submit_url_evidence(
    investigation_id: str,
    payload: UrlEvidenceInput,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Submit a suspicious URL for extraction, normalization, and lookalike analysis."""
    service = EvidenceService(db)
    return await service.ingest_url(
        investigation_id=investigation_id,
        url_str=payload.url,
        user_id=current_user.id or "",
    )


@router.get("/{investigation_id}/evidence", response_model=EvidenceListResponse)
async def list_case_evidence(
    investigation_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """List all evidence artifacts associated with an investigation."""
    service = EvidenceService(db)
    return await service.list_evidence(investigation_id=investigation_id)


@router.get("/{investigation_id}/evidence/{evidence_id}", response_model=EvidenceResponse)
async def get_evidence_detail(
    investigation_id: str,
    evidence_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Fetch parsed forensic telemetry for a specific evidence item."""
    service = EvidenceService(db)
    return await service.get_evidence(evidence_id=evidence_id)


# ==========================================
# FINDINGS & FORENSIC ANALYSIS PIPELINE
# ==========================================

@router.post("/{investigation_id}/analyze", response_model=AnalysisRunResponse)
async def trigger_investigation_analysis(
    investigation_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Executes the multi-engine forensic threat analysis pipeline across all case evidence."""
    service = AnalysisService(db)
    return await service.run_investigation_analysis(
        investigation_id=investigation_id,
        user_id=current_user.id or "",
    )


@router.get("/{investigation_id}/findings", response_model=FindingListResponse)
async def list_investigation_findings(
    investigation_id: str,
    severity: Optional[str] = Query(None, description="Optional severity filter (CRITICAL, HIGH, MEDIUM, LOW, SAFE)"),
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """List all extracted forensic findings for an investigation."""
    finding_repo = FindingRepository(db)
    items = await finding_repo.list_by_investigation(investigation_id=investigation_id, severity=severity)
    return FindingListResponse(
        total=len(items),
        investigation_id=investigation_id,
        items=[FindingResponse(**f.model_dump()) for f in items],
    )


@router.get("/{investigation_id}/report", response_model=IncidentReportResponse)
async def get_investigation_incident_report(
    investigation_id: str,
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Generate a cryptographic digital forensic incident audit report."""
    service = AnalysisService(db)
    return await service.generate_incident_report(
        investigation_id=investigation_id,
        investigator_name=current_user.full_name or current_user.email,
    )
