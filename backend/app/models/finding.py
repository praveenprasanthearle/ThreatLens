from datetime import datetime, timezone
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class FindingModel(BaseModel):
    id: str
    investigation_id: str
    type: str
    severity: str
    confidence: float
    evidence: str
    explanation: str
    source: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    related_indicators: List[str] = Field(default_factory=list)

    model_config = ConfigDict(populate_by_name=True)
