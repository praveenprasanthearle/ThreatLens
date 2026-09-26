from datetime import datetime, timezone
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class InvestigationModel(BaseModel):
    id: str = Field(..., description="Investigation ID, e.g. INV-2026-000001")
    title: str
    user_id: str
    status: str = "OPEN"  # OPEN, IN_PROGRESS, CLOSED, ARCHIVED
    threat_score: int = 0  # 0 to 100
    severity: str = "SAFE"  # SAFE, LOW, SUSPICIOUS, HIGH, CRITICAL
    confidence: float = 0.0  # 0.0 to 1.0 (0% to 100%)
    classification: str = "PENDING"  # PENDING, SAFE, PHISHING, BEC, SPAM, MALWARE
    attack_types: List[str] = Field(default_factory=list)
    summary: Optional[str] = None
    evidence_count: int = 0
    findings_count: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = ConfigDict(populate_by_name=True)
