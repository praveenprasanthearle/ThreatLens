from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class LookalikeAnalysisResult(BaseModel):
    is_lookalike: bool
    target_brand: Optional[str] = None
    technique: Optional[str] = None
    similarity_score: float = 0.0
    levenshtein_distance: Optional[int] = None
    explanation: Optional[str] = None


class PunycodeAnalysisResult(BaseModel):
    is_punycode: bool
    original_domain: str
    decoded_unicode: Optional[str] = None
    has_mixed_scripts: bool = False
    explanation: Optional[str] = None


class IpIntelligenceResult(BaseModel):
    ip: str
    is_private: bool
    is_loopback: bool
    asn: Optional[str] = None
    organization: Optional[str] = None
    country_code: Optional[str] = None
    risk_level: str


class ThreatIntelLookupResponse(BaseModel):
    query: str
    query_type: str  # DOMAIN, IP, URL
    normalized_target: str
    risk_score: int  # 0 to 100
    risk_level: str  # SAFE, LOW, SUSPICIOUS, HIGH, CRITICAL
    lookalike_analysis: Optional[LookalikeAnalysisResult] = None
    punycode_analysis: Optional[PunycodeAnalysisResult] = None
    ip_intelligence: Optional[IpIntelligenceResult] = None
    tld_reputation: Optional[Dict[str, Any]] = None
    indicators: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
