import pytest
import uuid
from datetime import datetime, timezone
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
from app.schemas.analysis import AnalysisResponse, ThreatIntelReport
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.core.exceptions import ResourceNotFoundException
from app.core.config import settings

# Use an in-memory SQLite database specifically for repository integration testing
TEST_DATABASE_URL = "sqlite:///:memory:"

@pytest.fixture(name="db_session")
def fixture_db_session():
    """Provides a fresh, isolated in-memory SQLite database session for each test."""
    original_persist_setting = settings.PERSIST_RAW_ANALYSIS_TEXT
    settings.PERSIST_RAW_ANALYSIS_TEXT = True

    engine = create_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False}
    )
    # Create all tables defined in metadata
    Base.metadata.create_all(bind=engine)
    
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)
        settings.PERSIST_RAW_ANALYSIS_TEXT = original_persist_setting

def test_sqlalchemy_repository_save_and_get(db_session):
    repo = SQLAlchemyAnalysisRepository(db_session)
    
    analysis_id = str(uuid.uuid4())
    request_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc)
    
    comp_statuses = {
        "validation": ComponentStatusState.COMPLETED,
        "ocr": ComponentStatusState.SKIPPED,
        "nlp": ComponentStatusState.UNAVAILABLE
    }
    
    mock_response = AnalysisResponse(
        analysis_id=analysis_id,
        request_id=request_id,
        status=AnalysisStatus.NOT_IMPLEMENTED,
        input_type=InputType.SMS,
        prediction=None,
        risk_level=None,
        risk_score=None,
        ml_confidence=None,
        indicator_score=None,
        threat_score=None,
        summary="Scan not implemented.",
        indicators=[],
        threat_intelligence=ThreatIntelReport(
            status=ComponentStatusState.UNAVAILABLE,
            providers={},
            urls=[]
        ),
        extracted_text="Verify your accounts now.",
        ocr_confidence=None,
        recommendations=[],
        warnings=["Unimplemented AI pipeline."],
        component_statuses=comp_statuses,
        created_at=created_at,
        is_mock=False
    )
    
    # Save the scan
    repo.save(mock_response, sender="+12345", subject="Urgent Action")
    
    # Retrieve the scan
    retrieved = repo.get_by_id(analysis_id)
    
    assert retrieved is not None
    assert retrieved.analysis_id == analysis_id
    assert retrieved.request_id == request_id
    assert retrieved.status == AnalysisStatus.NOT_IMPLEMENTED
    assert retrieved.input_type == InputType.SMS
    assert retrieved.extracted_text == "Verify your accounts now."
    assert retrieved.prediction is None
    assert retrieved.risk_score is None
    assert retrieved.component_statuses["validation"] == ComponentStatusState.COMPLETED
    assert retrieved.component_statuses["ocr"] == ComponentStatusState.SKIPPED
    assert retrieved.component_statuses["nlp"] == ComponentStatusState.UNAVAILABLE

def test_sqlalchemy_repository_list_all(db_session):
    repo = SQLAlchemyAnalysisRepository(db_session)
    
    # Save multiple scans
    for i in range(3):
        analysis_id = str(uuid.uuid4())
        mock_response = AnalysisResponse(
            analysis_id=analysis_id,
            request_id=str(uuid.uuid4()),
            status=AnalysisStatus.NOT_IMPLEMENTED,
            input_type=InputType.SMS,
            prediction=None,
            risk_level=None,
            risk_score=None,
            ml_confidence=None,
            indicator_score=None,
            threat_score=None,
            summary="Scan not implemented.",
            indicators=[],
            threat_intelligence=ThreatIntelReport(
                status=ComponentStatusState.UNAVAILABLE,
                providers={},
                urls=[]
            ),
            extracted_text=f"Text msg {i}",
            ocr_confidence=None,
            recommendations=[],
            warnings=[],
            component_statuses={"validation": ComponentStatusState.COMPLETED},
            created_at=datetime.now(timezone.utc),
            is_mock=False
        )
        repo.save(mock_response)
        
    records = repo.list_all(limit=10)
    assert len(records) == 3
    # Check ordering is descending (latest first)
    assert records[0].extracted_text == "Text msg 2"

def test_sqlalchemy_repository_feedback(db_session):
    repo = SQLAlchemyAnalysisRepository(db_session)
    
    analysis_id = str(uuid.uuid4())
    mock_response = AnalysisResponse(
        analysis_id=analysis_id,
        request_id=str(uuid.uuid4()),
        status=AnalysisStatus.NOT_IMPLEMENTED,
        input_type=InputType.SMS,
        prediction=None,
        risk_level=None,
        risk_score=None,
        ml_confidence=None,
        indicator_score=None,
        threat_score=None,
        summary="Scan not implemented.",
        indicators=[],
        threat_intelligence=ThreatIntelReport(
            status=ComponentStatusState.UNAVAILABLE,
            providers={},
            urls=[]
        ),
        extracted_text="Verify accounts",
        ocr_confidence=None,
        recommendations=[],
        warnings=[],
        component_statuses={"validation": ComponentStatusState.COMPLETED},
        created_at=datetime.now(timezone.utc),
        is_mock=False
    )
    
    # Try to save feedback on non-existent scan ID
    with pytest.raises(ResourceNotFoundException):
        repo.save_feedback(
            analysis_id=str(uuid.uuid4()),
            helpful=True,
            incorrect_prediction=False,
            expected_label=None,
            comments="Good"
        )
        
    # Save the scan first
    repo.save(mock_response)
    
    # Save feedback successfully
    repo.save_feedback(
        analysis_id=analysis_id,
        helpful=True,
        incorrect_prediction=False,
        expected_label=None,
        comments="Very accurate mock reporting."
    )
    
    # Feedback row count in database should be 1
    feedback_count = db_session.execute(
        text("SELECT count(*) FROM feedback")
    ).scalar()
    assert feedback_count == 1

def test_sqlalchemy_repository_dashboard_summary(db_session):
    repo = SQLAlchemyAnalysisRepository(db_session)
    
    # Save 1 high risk scan, 1 low risk scan, and 1 not_implemented scan
    scan_configs = [
        ("high", 85),
        ("low", 15),
        (None, None)
    ]
    
    for level, score in scan_configs:
        analysis_id = str(uuid.uuid4())
        mock_response = AnalysisResponse(
            analysis_id=analysis_id,
            request_id=str(uuid.uuid4()),
            status=AnalysisStatus.NOT_IMPLEMENTED,
            input_type=InputType.SMS,
            prediction=None,
            risk_level=level,
            risk_score=score,
            ml_confidence=None,
            indicator_score=None,
            threat_score=None,
            summary="Scan summary.",
            indicators=[],
            threat_intelligence=ThreatIntelReport(
                status=ComponentStatusState.UNAVAILABLE,
                providers={},
                urls=[]
            ),
            extracted_text="Check stats",
            ocr_confidence=None,
            recommendations=[],
            warnings=[],
            component_statuses={"validation": ComponentStatusState.COMPLETED},
            created_at=datetime.now(timezone.utc),
            is_mock=False
        )
        repo.save(mock_response)
        
    summary = repo.get_dashboard_summary()
    assert summary["total_analyses"] == 3
    assert summary["high_risk_count"] == 1
    assert summary["low_risk_count"] == 1
    assert len(summary["recent_analyses"]) == 3
    assert "daily_tip" in summary
