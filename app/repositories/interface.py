import abc
from typing import List, Optional
from app.schemas.analysis import AnalysisResponse

class AnalysisRepositoryInterface(abc.ABC):
    """Abstract interface class defining scan and feedback persistence boundaries."""

    @abc.abstractmethod
    def save(
        self, 
        analysis: AnalysisResponse, 
        sender: Optional[str] = None, 
        subject: Optional[str] = None,
        user_id: Optional[str] = None
    ) -> None:
        """Persists the complete analysis response and request metadata."""
        pass

    @abc.abstractmethod
    def get_by_id(self, analysis_id: str) -> Optional[AnalysisResponse]:
        """Retrieves transient or stored scan report details by transaction ID."""
        pass

    @abc.abstractmethod
    def list_all(self, limit: int = 20, offset: int = 0, user_id: Optional[str] = None) -> List[AnalysisResponse]:
        """Lists scan history records, optionally isolated by user_id."""
        pass

    @abc.abstractmethod
    def save_feedback(
        self,
        analysis_id: str,
        helpful: Optional[bool],
        incorrect_prediction: bool,
        expected_label: Optional[str],
        comments: Optional[str],
        user_id: Optional[str] = None
    ) -> None:
        """Stores user review and correctness feedback associated with a scan."""
        pass

    @abc.abstractmethod
    def get_dashboard_summary(self, user_id: Optional[str] = None) -> dict:
        """Computes summary metrics, optionally isolated by user_id."""
        pass
