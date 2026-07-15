import threading
import logging
from typing import Dict, List, Optional
from app.repositories.interface import AnalysisRepositoryInterface
from app.schemas.analysis import AnalysisResponse
from app.core.exceptions import ResourceNotFoundException

logger = logging.getLogger("app.repositories.in_memory")

class InMemoryAnalysisRepository(AnalysisRepositoryInterface):
    """Isolated thread-safe cache repository representing transient analyses.
    
    WARNING:
    This is development-only in-memory storage. All records will be lost
    upon process reload or server restarts.
    """
    
    def __init__(self):
        self._lock = threading.Lock()
        self._storage: Dict[str, AnalysisResponse] = {}
        self._feedback: List[dict] = []

    def save(
        self, 
        analysis: AnalysisResponse, 
        sender: Optional[str] = None, 
        subject: Optional[str] = None,
        user_id: Optional[str] = None
    ) -> None:
        with self._lock:
            if user_id:
                # Store user_id on the object dynamically for testing isolation
                setattr(analysis, "user_id", user_id)
            self._storage[analysis.analysis_id] = analysis
            logger.info(f"[In-Memory] Persisted analysis {analysis.analysis_id} (transient).")

    def get_by_id(self, analysis_id: str) -> Optional[AnalysisResponse]:
        with self._lock:
            return self._storage.get(analysis_id)

    def list_all(self, limit: int = 20, offset: int = 0, user_id: Optional[str] = None) -> List[AnalysisResponse]:
        with self._lock:
            # Filter by user_id if specified in the call
            records = self._storage.values()
            if user_id:
                # We assume client code set custom mock schema parameters
                records = [r for r in records if getattr(r, "user_id", None) == user_id]
                
            # Return sorted by created_at descending
            all_records = sorted(
                records,
                key=lambda x: x.created_at,
                reverse=True
            )
            return all_records[offset:offset + limit]

    def save_feedback(
        self,
        analysis_id: str,
        helpful: Optional[bool],
        incorrect_prediction: bool,
        expected_label: Optional[str],
        comments: Optional[str],
        user_id: Optional[str] = None
    ) -> None:
        with self._lock:
            if analysis_id not in self._storage:
                raise ResourceNotFoundException(f"Scan session '{analysis_id}' was not found.")
            
            feedback_entry = {
                "analysis_id": analysis_id,
                "helpful": helpful,
                "incorrect_prediction": incorrect_prediction,
                "expected_label": expected_label,
                "comments": comments
            }
            self._feedback.append(feedback_entry)
            logger.info(f"[In-Memory] Feedback stored for scan {analysis_id}.")

    def get_dashboard_summary(self, user_id: Optional[str] = None) -> dict:
        with self._lock:
            history = list(self._storage.values())
            if user_id:
                history = [r for r in history if getattr(r, "user_id", None) == user_id]
                
            total = len(history)
            high = sum(1 for r in history if r.risk_level == "high")
            medium = sum(1 for r in history if r.risk_level == "medium")
            low = sum(1 for r in history if r.risk_level == "low")
            
            return {
                "total_analyses": total,
                "high_risk_count": high,
                "medium_risk_count": medium,
                "low_risk_count": low,
                "recent_analyses": history[:5],
                "daily_tip": {
                    "title": "Verify UPI Payment Requests",
                    "content": "UPI transactions cannot be reversed easily. Never transfer money to a caller claiming you won a sweepstakes or reward."
                }
            }

# Singleton Instance for fallback/unit test injects
in_memory_repo = InMemoryAnalysisRepository()
