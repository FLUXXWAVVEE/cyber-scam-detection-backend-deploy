from fastapi import APIRouter, Depends, status
from app.schemas.feedback import FeedbackRequest
from app.dependencies.services import get_analysis_repository
from app.dependencies.auth import get_optional_current_user
from app.repositories.interface import AnalysisRepositoryInterface
from app.core.exceptions import InvalidInputException
from app.core.error_codes import ErrorCode
from app.db.models.user import User
from typing import Optional

router = APIRouter()

@router.post(
    "/feedback", 
    summary="Submit report feedback", 
    status_code=status.HTTP_200_OK,
    tags=["Feedback Management"]
)
def submit_feedback(
    payload: FeedbackRequest,
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> dict:
    """Stores user correctness review comments in the PostgreSQL database."""
    # Validate comment length
    if payload.comments and len(payload.comments) > 1000:
         raise InvalidInputException(
             "Comments cannot exceed 1000 characters.",
             ErrorCode.CONTENT_TOO_LARGE
         )
         
    user_id_str = str(current_user.id) if current_user else None

    # Save feedback
    repo.save_feedback(
        analysis_id=payload.analysis_id,
        helpful=payload.helpful,
        incorrect_prediction=payload.incorrect_prediction if payload.incorrect_prediction is not None else False,
        expected_label=payload.expected_label,
        comments=payload.comments,
        user_id=user_id_str
    )
    
    return {"status": "success"}
