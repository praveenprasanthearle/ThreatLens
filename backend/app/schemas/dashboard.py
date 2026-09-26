from typing import Dict, List
from pydantic import BaseModel
from app.schemas.investigation import InvestigationResponse


class SecurityOverviewStats(BaseModel):
    emails_analyzed: int = 0
    threats_detected: int = 0
    critical_threats: int = 0
    open_investigations: int = 0


class ThreatDistributionItem(BaseModel):
    category: str  # SAFE, LOW, SUSPICIOUS, HIGH, CRITICAL
    count: int
    percentage: float


class ThreatActivityPoint(BaseModel):
    date: str
    threats_count: int
    clean_count: int


class DashboardStatsResponse(BaseModel):
    overview: SecurityOverviewStats
    distribution: List[ThreatDistributionItem]
    activity: List[ThreatActivityPoint]
    recent_investigations: List[InvestigationResponse]
