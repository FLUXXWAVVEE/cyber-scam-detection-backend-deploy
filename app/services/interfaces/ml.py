import abc
from typing import Any, Optional, Tuple

class MLDetectionServiceInterface(abc.ABC):
    """Abstract interface defining future Logistic Regression classifier inference tasks."""
    
    @abc.abstractmethod
    def predict_scam(self, nlp_features: Any) -> Tuple[Optional[str], Optional[int]]:
        """Classifies text into scam or safe.
        Returns:
            Tuple[prediction_label, ml_confidence_score]
        """
        pass
