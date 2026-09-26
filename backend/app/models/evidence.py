from datetime import datetime, timezone
from typing import Any, Dict, Optional
from pydantic import BaseModel, ConfigDict, Field


class EvidenceModel(BaseModel):
    id: str
    investigation_id: str
    evidence_type: str  # EML, RAW_EMAIL, HEADERS, URL
    filename: Optional[str] = None
    file_size: Optional[int] = None
    sha256_hash: Optional[str] = None
    raw_content: Optional[str] = None
    parsed_data: Optional[Dict[str, Any]] = None
    processing_status: str = "PENDING"  # PENDING, PARSED, ANALYZED, FAILED
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = ConfigDict(populate_by_name=True)
