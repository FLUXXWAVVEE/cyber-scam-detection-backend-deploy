import abc
from typing import List, Optional

class RecommendationServiceInterface(abc.ABC):
    """Abstract interface defining future dynamic response mitigations."""
    
    @abc.abstractmethod
    def generate_recommendations(self, prediction: Optional[str], risk_level: Optional[str]) -> List[str]:
        """Provides instructions corresponding to target risk categories."""
        pass
