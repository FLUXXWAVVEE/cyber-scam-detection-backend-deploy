import abc
from typing import List, Optional, Tuple
from app.schemas.analysis import IndicatorMatch

class ScamIndicatorServiceInterface(abc.ABC):
    """Abstract interface defining future scam keyword and regex match scans."""
    
    @abc.abstractmethod
    def detect_indicators(self, text: str) -> Tuple[List[IndicatorMatch], Optional[int]]:
        """Scans text for urgent terms, fake rewards, OTP indicators, etc.
        Returns:
            Tuple[list_of_indicator_match_objects, indicators_score]
        """
        pass
