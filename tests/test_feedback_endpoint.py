import pytest
import uuid
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.core.config import settings
from app.db.models.feedback import Feedback
from app.schemas.feedback import FeedbackRequest
from app.schemas.common import ComponentStatusState


@pytest.fixture(autouse=True)
def setup_database_enabled(monkeypatch):
    """Ensure database environment flag is active."""
    monkeypatch.setattr(settings, "DATABASE_ENABLED", True)


@pytest.fixture(name="client")
def fixture_client():
    """Provides an isolated TestClient instance."""
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db_session():
    """Provides a fresh database session linked to the test DB."""
    from app.db.session import SessionLocal
    db = SessionLocal()
    try:
        # Clear existing feedback entries to prevent constraint pollution
        db.execute(text("DELETE FROM feedback"))
        db.commit()
        yield db
    finally:
        db.close()


def create_mock_analysis(db_session: Session, analysis_id: str):
    """Helper creating a valid mock analysis session inside SQLite."""
    from app.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
    from app.schemas.analysis import AnalysisResponse
    from app.schemas.common import InputType, AnalysisStatus
    from app.schemas.analysis import ThreatIntelReport
    
    repo = SQLAlchemyAnalysisRepository(db_session)
    
    mock_response = AnalysisResponse(
        analysis_id=analysis_id,
        request_id=str(uuid.uuid4()),
        status=AnalysisStatus.COMPLETED,
        input_type=InputType.URL,
        prediction="safe",
        risk_level="low",
        risk_score=10,
        ml_confidence=90,
        indicator_score=2,
        threat_score=0,
        summary="Clean report summary",
        is_mock=True,
        created_at=datetime.now(timezone.utc),
        extracted_text="Mock scan content",
        threat_intelligence=ThreatIntelReport(
            status=ComponentStatusState.UNAVAILABLE,
            providers={},
            urls=[]
        ),
        recommendations=[],
        warnings=[],
        component_statuses={}
    )
    repo.save(mock_response)


def test_positive_feedback_submission(client: TestClient, db_session: Session):
    """Submitting positive feedback without expected_label succeeds and persists correctly."""
    analysis_id = str(uuid.uuid4())
    create_mock_analysis(db_session, analysis_id)
    
    payload = {
        "analysis_id": analysis_id,
        "helpful": True,
        "incorrect_prediction": False,
        "comments": "Great scam detection tool!"
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 200
    assert response.json() == {"status": "success"}
    
    # Assert database storage
    db_feed = db_session.query(Feedback).filter(Feedback.analysis_id == uuid.UUID(analysis_id)).first()
    assert db_feed is not None
    assert db_feed.helpful is True
    assert db_feed.incorrect_prediction is False
    assert db_feed.expected_label is None
    assert db_feed.comments == "Great scam detection tool!"


def test_negative_feedback_submission_safe(client: TestClient, db_session: Session):
    """Submitting negative feedback with expected_label = 'safe' persists correctly."""
    analysis_id = str(uuid.uuid4())
    create_mock_analysis(db_session, analysis_id)
    
    payload = {
        "analysis_id": analysis_id,
        "helpful": False,
        "incorrect_prediction": True,
        "issues": ["incorrect_scam_prediction"],
        "expected_label": "safe",
        "comments": "Should be safe, not scam!"
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 200
    assert response.json() == {"status": "success"}
    
    db_feed = db_session.query(Feedback).filter(Feedback.analysis_id == uuid.UUID(analysis_id)).first()
    assert db_feed is not None
    assert db_feed.helpful is False
    assert db_feed.incorrect_prediction is True
    assert db_feed.expected_label == "safe"


def test_negative_feedback_submission_scam(client: TestClient, db_session: Session):
    """Submitting negative feedback with expected_label = 'scam' persists correctly."""
    analysis_id = str(uuid.uuid4())
    create_mock_analysis(db_session, analysis_id)
    
    payload = {
        "analysis_id": analysis_id,
        "helpful": False,
        "incorrect_prediction": True,
        "issues": ["incorrect_safe_prediction"],
        "expected_label": "scam"
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 200
    
    db_feed = db_session.query(Feedback).filter(Feedback.analysis_id == uuid.UUID(analysis_id)).first()
    assert db_feed is not None
    assert db_feed.helpful is False
    assert db_feed.incorrect_prediction is True
    assert db_feed.expected_label == "scam"


def test_feedback_submission_expected_label_none(client: TestClient, db_session: Session):
    """Submitting feedback with expected_label = null (or omitted entirely) is accepted and persists as None."""
    analysis_id = str(uuid.uuid4())
    create_mock_analysis(db_session, analysis_id)
    
    payload = {
        "analysis_id": analysis_id,
        "helpful": True,
        "expected_label": None
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 200
    
    db_feed = db_session.query(Feedback).filter(Feedback.analysis_id == uuid.UUID(analysis_id)).first()
    assert db_feed is not None
    assert db_feed.expected_label is None


def test_feedback_submission_invalid_expected_label(client: TestClient, db_session: Session):
    """Submitting an invalid expected_label value yields a 422 validation response instead of 500 error."""
    analysis_id = str(uuid.uuid4())
    create_mock_analysis(db_session, analysis_id)
    
    payload = {
        "analysis_id": analysis_id,
        "helpful": False,
        "expected_label": "invalid_value_here"
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 422


def test_feedback_submission_unknown_analysis_id(client: TestClient, db_session: Session):
    """Submitting feedback to an unknown scan session UUID returns 404 Not Found."""
    random_id = str(uuid.uuid4())
    
    payload = {
        "analysis_id": random_id,
        "helpful": True
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 404


def test_feedback_submission_invalid_payload(client: TestClient):
    """Submitting malformed request fields returns a 422 validation response."""
    payload = {
        "analysis_id": "not-a-uuid-string",
        "helpful": "not-a-boolean"
    }
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 422


def test_feedback_backward_compatibility(client: TestClient, db_session: Session):
    """Assert backward compatibility: submitting old payload format lacking expected_label succeeds."""
    analysis_id = str(uuid.uuid4())
    create_mock_analysis(db_session, analysis_id)
    
    # Old minimal payload (omitting expected_label and incorrect_prediction)
    payload = {
        "analysis_id": analysis_id,
        "helpful": True
    }
    
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code == 200
    
    db_feed = db_session.query(Feedback).filter(Feedback.analysis_id == uuid.UUID(analysis_id)).first()
    assert db_feed is not None
    assert db_feed.helpful is True
    assert db_feed.incorrect_prediction is False  # Assert safe default mapping
    assert db_feed.expected_label is None


def test_feedback_request_contract_alignment():
    """Regression check confirming that Pydantic fields match feedback endpoint expectations."""
    # Ensure expected_label is defined as a field in FeedbackRequest
    assert "expected_label" in FeedbackRequest.model_fields
    
    # Verify expected_label validation requirements
    field = FeedbackRequest.model_fields["expected_label"]
    assert field.is_required() is False
    assert field.default is None
