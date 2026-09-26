from abc import ABC, abstractmethod
from typing import Any, Dict, List
from app.models.finding import FindingModel


class BaseAnalyzer(ABC):
    """Abstract base class for all ThreatLens forensic analysis engines."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the analysis engine (e.g. HeaderAnalyzer, DomainAnalyzer)."""
        pass

    @abstractmethod
    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        """Runs rule/heuristic analysis on parsed evidence data and returns a list of Findings."""
        pass
