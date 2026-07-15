import logging
from fastapi import APIRouter, Depends
from typing import Dict
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.core.config import settings
from app.schemas.common import ComponentStatusState
from app.db.session import get_db

router = APIRouter()
logger = logging.getLogger("app.api.v1.health")

@router.get("/health", summary="Liveness Probe check", tags=["System Utility"])
def health_check() -> Dict[str, str]:
    """Simple check to confirm the FastAPI server process is active."""
    return {
        "status": "ok",
        "service": "cyber-scam-detection-api",
        "version": settings.APP_VERSION
    }

@router.get("/ready", summary="Readiness Probe check", tags=["System Utility"])
def readiness_check(db: Session = Depends(get_db)) -> Dict[str, str]:
    """Honest readiness probe. Tells which downstream AI and database layers are ready."""
    db_status = ComponentStatusState.UNAVAILABLE.value
    
    if settings.DATABASE_ENABLED:
        try:
            # Bounded execution check to ensure Neon/PostgreSQL is reachable
            # Setting a local timeout or executing a fast query SELECT 1
            db.execute(text("SELECT 1"))
            db_status = "ready"
        except Exception as e:
            logger.warning(f"Database readiness query failed: {str(e)}")
            db_status = ComponentStatusState.UNAVAILABLE.value

    return {
        "api": "ready",
        "validation": "ready",
        "upload_handling": "ready",
        "ocr": ComponentStatusState.UNAVAILABLE.value,
        "nlp": ComponentStatusState.UNAVAILABLE.value,
        "ml": ComponentStatusState.UNAVAILABLE.value,
        "threat_intelligence": ComponentStatusState.UNAVAILABLE.value,
        "database": db_status
    }
