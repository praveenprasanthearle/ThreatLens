from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=3, description="Investigation title")
    summary: Optional[str] = None


class InvestigationResponse(BaseModel):
    id: str
    title: str
    user_id: str
    status: str
    threat_score: int
    severity: str
    confidence: float
    classification: str
    attack_types: List[str] = Field(default_factory=list)
    summary: Optional[str] = None
    evidence_count: int = 0
    findings_count: int = 0
    created_at: datetime
    updated_at: datetime


class InvestigationListResponse(BaseModel):
    total: int
    items: List[InvestigationResponse]
