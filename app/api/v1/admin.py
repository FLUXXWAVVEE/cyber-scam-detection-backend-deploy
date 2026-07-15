import logging
from typing import List, Dict
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import select, func

from app.db.session import get_db
from app.db.models.user import User
from app.db.models.user_session import UserSession
from app.db.models.analysis import Analysis
from app.db.models.feedback import Feedback
from app.dependencies.auth import require_admin
from app.core.config import settings

router = APIRouter()
logger = logging.getLogger("app.api.v1.admin")

@router.get(
    "/admin/summary",
    summary="Get Admin Dashboard Metrics",
    tags=["Admin Console"]
)
def get_admin_summary(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
) -> dict:
    """Returns aggregated metadata and a bounded set of recent feedback signals."""
    # Compute aggregates
    total_volume = db.execute(select(func.count(Analysis.id))).scalar() or 0
    total_users = db.execute(select(func.count(User.id))).scalar() or 0
    active_sessions = db.execute(select(func.count(UserSession.id)).where(UserSession.revoked_at.is_(None))).scalar() or 0

    # Fetch last 5 feedback entries (bounded)
    feedback_stmt = select(Feedback).order_by(Feedback.created_at.desc()).limit(5)
    feedback_records = db.execute(feedback_stmt).scalars().all()

    feedback_entries = [
        {
            "id": str(f.id),
            "analysis_id": str(f.analysis_id),
            "helpful": f.helpful,
            "incorrect_prediction": f.incorrect_prediction,
            "comments": f.comments
        }
        for f in feedback_records
    ]

    # Map core plugins to their health/mock statuses cleanly
    system_status = {
        "fastapi_server": "online",
        "spacy_nlp": "mock" if settings.NLP_ENABLED else "unavailable",
        "easy_ocr": "mock" if settings.OCR_ENABLED else "unavailable",
        "virustotal_api": "mock" if settings.THREAT_INTELLIGENCE_ENABLED else "unavailable",
        "whois_api": "mock" if settings.THREAT_INTELLIGENCE_ENABLED else "unavailable"
    }

    return {
        "total_volume": total_volume,
        "total_users": total_users,
        "active_sessions": active_sessions,
        "feedback_entries": feedback_entries,
        "system_status": system_status
    }

@router.get(
    "/admin/feedback",
    summary="Get Paginated User Feedback Logs",
    tags=["Admin Console"]
)
def get_admin_feedback(
    limit: int = Query(20, ge=1, le=50),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
) -> List[dict]:
    """Returns a paginated list of submitted user feedback comments (sanitized)."""
    feedback_stmt = select(Feedback).order_by(Feedback.created_at.desc()).limit(limit).offset(offset)
    feedback_records = db.execute(feedback_stmt).scalars().all()

    return [
        {
            "id": str(f.id),
            "analysis_id": str(f.analysis_id),
            "helpful": f.helpful,
            "incorrect_prediction": f.incorrect_prediction,
            "expected_label": f.expected_label,
            "comments": f.comments,
            "created_at": f.created_at
        }
        for f in feedback_records
    ]
