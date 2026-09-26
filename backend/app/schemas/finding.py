from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class FindingResponse(BaseModel):
    id: str
    investigation_id: str
    type: str
    severity: str
    confidence: float
    evidence: str
    explanation: str
    source: str
    timestamp: datetime
    related_indicators: List[str] = Field(default_factory=list)

    model_config = ConfigDict(populate_by_name=True)


class FindingListResponse(BaseModel):
    total: int
    investigation_id: str
    items: List[FindingResponse]


class AnalysisRunResponse(BaseModel):
    investigation_id: str
    threat_score: int
    severity: str
    confidence: float
    classification: str
    attack_types: List[str]
    findings_count: int
    findings: List[FindingResponse]
    summary: str


class QuickScanRequest(BaseModel):
    scan_type: str = Field(..., description="EML_TEXT, HEADERS, or URL")
    content: str = Field(..., description="Raw text, headers string, or URL")
    filename: Optional[str] = None


class QuickScanResponse(BaseModel):
    scan_id: str
    scan_type: str
    sha256_hash: str
    threat_score: int
    severity: str
    confidence: float
    classification: str
    attack_types: List[str]
    findings: List[FindingResponse]
    summary: str
    parsed_evidence: Dict[str, Any]


class PromoteScanRequest(BaseModel):
    scan_id: str
    title: Optional[str] = None
    summary: Optional[str] = None
    parsed_evidence: Dict[str, Any]
    findings: List[Dict[str, Any]]
    threat_score: int
    severity: str
    confidence: float
    classification: str
    attack_types: List[str]


class MitreAttackMapping(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    description: str


class RemediationRecommendation(BaseModel):
    priority: str
    action: str
    target: str
    rationale: str


class IncidentReportResponse(BaseModel):
    investigation_id: str
    title: str
    generated_at: datetime
    investigator: str
    status: str
    threat_score: int
    severity: str
    confidence: float
    classification: str
    attack_types: List[str]
    summary: str
    evidence_count: int
    findings_count: int
    cryptographic_hashes: List[Dict[str, str]]
    findings: List[FindingResponse]
    mitre_mappings: List[MitreAttackMapping]
    remediation_plan: List[RemediationRecommendation]
