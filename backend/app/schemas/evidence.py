from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RawEmailEvidenceInput(BaseModel):
    raw_content: str = Field(..., min_length=10, description="Raw RFC 822 email text")
    filename: Optional[str] = "pasted_email.eml"


class HeadersEvidenceInput(BaseModel):
    headers_text: str = Field(..., min_length=10, description="Raw email headers")


class UrlEvidenceInput(BaseModel):
    url: str = Field(..., min_length=4, description="Suspicious URL to inspect")


class EvidenceResponse(BaseModel):
    id: str
    investigation_id: str
    evidence_type: str
    filename: Optional[str] = None
    file_size: Optional[int] = None
    sha256_hash: Optional[str] = None
    processing_status: str
    parsed_data: Optional[Dict[str, Any]] = None
    created_at: datetime


class EvidenceListResponse(BaseModel):
    total: int
    items: List[EvidenceResponse]
