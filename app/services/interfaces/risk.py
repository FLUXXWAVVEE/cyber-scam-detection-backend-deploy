import abc
from typing import Optional, Tuple

class RiskScoringServiceInterface(abc.ABC):
    """Abstract interface defining future authoritative risk calculation algorithms."""
    
    @abc.abstractmethod
    def calculate_risk(
        self,
        ml_confidence: Optional[int],
        indicator_score: Optional[int],
        threat_score: Optional[int],
        ocr_confidence: Optional[int] = None,
        metadata_confidence: Optional[int] = None
    ) -> dict:
        """Combines pipeline component scores using backend-authoritative weights.
        Returns:
            dict containing risk metrics
        """
        pass
