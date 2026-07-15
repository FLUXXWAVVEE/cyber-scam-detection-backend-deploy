import abc
from typing import List, Optional
from app.schemas.analysis import IndicatorMatch

class ExplanationServiceInterface(abc.ABC):
    """Abstract interface defining future NLP reason builders."""
    
    @abc.abstractmethod
    def generate_explanation(self, indicators: List[IndicatorMatch], prediction: Optional[str]) -> str:
        """Constructs plain language descriptions of scam characteristics."""
        pass
