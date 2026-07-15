import os
import uuid
import pytest
from datetime import datetime, timezone
from sqlalchemy import create_engine, text, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.db.base import Base
from app.db.models import *
from app.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
from app.schemas.analysis import AnalysisResponse, ThreatIntelReport
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.core.exceptions import ResourceNotFoundException

# Retrieve Postgres test URL from environment variable
TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")

# Skip all tests in this file if TEST_DATABASE_URL is not set
if not TEST_DATABASE_URL:
    pytest.skip(
        "TEST_DATABASE_URL env var is unset. Skipping PostgreSQL integration tests.",
        allow_module_level=True
    )

# Strict Guard: Do not run destructive tests against primary DATABASE_URL
PRIMARY_DATABASE_URL = os.getenv("DATABASE_URL")
if PRIMARY_DATABASE_URL and TEST_DATABASE_URL == PRIMARY_DATABASE_URL:
    raise RuntimeError(
        "Safety Protection Guard: TEST_DATABASE_URL is identical to primary DATABASE_URL. "
        "Postgres integration tests are blocked to prevent destructive operations on the runtime database."
    )

@pytest.fixture(scope="module")
def postgres_engine():
    """Initializes and drops tables cleanly on the target test database."""
    engine = create_engine(TEST_DATABASE_URL)
    
    # Enable test settings overrides
    settings.DATABASE_ENABLED = True
    settings.PERSIST_RAW_ANALYSIS_TEXT = True
    
    # Build schema
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        # Drop all tables to clean up test database
        Base.metadata.drop_all(bind=engine)

@pytest.fixture
def db_session(postgres_engine):
    """Provides a transactional database session, rolled back after each test."""
    Session = sessionmaker(bind=postgres_engine)
    session = Session()
    try:
        yield session
    finally:
        session.rollback()
        session.close()

def test_postgres_connection_and_readiness(db_session):
    """1 & 18. Verifies direct database connectivity using a SELECT 1 query."""
    result = db_session.execute(text("SELECT 1")).scalar()
    assert result == 1

def test_postgres_native_uuid_and_guid_roundtrip(db_session):
    """3, 4 & 7. Verifies UUID and custom GUID conversion mappings on PostgreSQL."""
    repo = SQLAlchemyAnalysisRepository(db_session)
    analysis_id = str(uuid.uuid4())
    request_id = str(uuid.uuid4())
    
    # We must explicitly enable raw text persistence setting for this repo test
    settings.PERSIST_RAW_ANALYSIS_TEXT = True
    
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
        extracted_text="Native UUID test message",
        ocr_confidence=None,
        recommendations=[],
        warnings=[],
        component_statuses={"validation": ComponentStatusState.COMPLETED},
        created_at=datetime.now(timezone.utc),
        is_mock=False
    )
    
    repo.save(mock_response)
    
    # Query row using direct UUID filtering
    retrieved = repo.get_by_id(analysis_id)
    assert retrieved is not None
    assert retrieved.analysis_id == analysis_id
    assert retrieved.request_id == request_id
    assert isinstance(uuid.UUID(retrieved.analysis_id), uuid.UUID)

def test_postgres_json_and_timezone_roundtrip(db_session):
    """5, 6 & 20. Verifies timezone-aware DateTime and JSON structures preserve integrity on reload."""
    analysis_uuid = uuid.uuid4()
    now_utc = datetime.now(timezone.utc)
    
    db_analysis = Analysis(
        id=analysis_uuid,
        input_type="sms",
        status="not_implemented",
        created_at=now_utc,
        updated_at=now_utc,
        is_mock=False
    )
    db_session.add(db_analysis)
    
    url_uuid = uuid.uuid4()
    db_url = ExtractedUrl(
        id=url_uuid,
        analysis_id=analysis_uuid,
        url="https://scam-site.com",
        domain="scam-site.com",
        position_metadata={"token_index": 5, "start_char": 20},
        created_at=now_utc
    )
    db_session.add(db_url)
    db_session.commit()
    
    # Retrieve in a separate connection session
    db_session.expire_all()
    queried = db_session.execute(
        select(ExtractedUrl).where(ExtractedUrl.id == url_uuid)
    ).scalar_one()
    
    # Verify timezone-aware timestamp
    assert queried.created_at.tzinfo is not None
    assert queried.created_at.tzname() in ("UTC", "UTC+00:00", "GMT")
    # Verify JSON structure
    assert queried.position_metadata["token_index"] == 5

def test_postgres_unique_constraints_enforcement(db_session):
    """11 & 12. Verifies table uniqueness constraints on PostgreSQL."""
    analysis_uuid = uuid.uuid4()
    now_utc = datetime.now(timezone.utc)
    
    db_analysis = Analysis(
        id=analysis_uuid,
        input_type="sms",
        status="not_implemented",
        created_at=now_utc,
        updated_at=now_utc,
        is_mock=False
    )
    db_session.add(db_analysis)
    db_session.commit()
    
    # Test Duplicate Component Status Uniqueness
    db_session.add(AnalysisComponentStatus(
        id=uuid.uuid4(), analysis_id=analysis_uuid, component_name="ocr", status="skipped", updated_at=now_utc
    ))
    db_session.commit()
    
    db_session.add(AnalysisComponentStatus(
        id=uuid.uuid4(), analysis_id=analysis_uuid, component_name="ocr", status="running", updated_at=now_utc
    ))
    
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Test Duplicate Input Uniqueness
    db_session.add(AnalysisInput(
        id=uuid.uuid4(), analysis_id=analysis_uuid, input_type="sms", created_at=now_utc
    ))
    db_session.commit()
    
    db_session.add(AnalysisInput(
        id=uuid.uuid4(), analysis_id=analysis_uuid, input_type="sms", created_at=now_utc
    ))
    
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

def test_postgres_foreign_key_delete_behaviors(db_session):
    """13, 14 & 15. Verifies ON DELETE CASCADE and ON DELETE SET NULL on PostgreSQL."""
    # Create User
    user_uuid = uuid.uuid4()
    user = User(
        id=user_uuid,
        email="test_cascade@example.com",
        role="user",
        is_active=True,
        is_verified=False,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc)
    )
    db_session.add(user)
    
    # Create Analysis owned by User
    analysis_uuid = uuid.uuid4()
    analysis = Analysis(
        id=analysis_uuid,
        user_id=user_uuid,
        input_type="sms",
        status="not_implemented",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
        is_mock=False
    )
    db_session.add(analysis)
    
    # Add input child record
    db_session.add(AnalysisInput(
        id=uuid.uuid4(), analysis_id=analysis_uuid, input_type="sms", created_at=datetime.now(timezone.utc)
    ))
    db_session.commit()
    
    # 1. Delete User -> Analysis user_id should be set to NULL (ON DELETE SET NULL)
    db_session.delete(user)
    db_session.commit()
    
    db_session.expire_all()
    analysis_record = db_session.execute(
        select(Analysis).where(Analysis.id == analysis_uuid)
    ).scalar_one()
    assert analysis_record.user_id is None # SET NULL check passed
    
    # 2. Delete Analysis -> Input child record should be deleted (ON DELETE CASCADE)
    db_session.delete(analysis_record)
    db_session.commit()
    
    input_count = db_session.execute(
        select(AnalysisInput).where(AnalysisInput.analysis_id == analysis_uuid)
    ).scalars().all()
    assert len(input_count) == 0 # CASCADE delete check passed

def test_postgres_transaction_rollback_and_session_safety(db_session):
    """17. Verifies failed database operations trigger rollback and do not pollute the session."""
    analysis_uuid = uuid.uuid4()
    
    # Invalid foreign key reference to non-existent analysis_id
    bad_input = AnalysisInput(
        id=uuid.uuid4(),
        analysis_id=uuid.uuid4(), # non-existent parent
        input_type="sms",
        created_at=datetime.now(timezone.utc)
    )
    db_session.add(bad_input)
    
    with pytest.raises(IntegrityError):
        db_session.commit()
    
    # Transaction must rollback cleanly
    db_session.rollback()
    
    # Session must still be usable for subsequent healthy queries
    healthy_user = User(
        id=uuid.uuid4(),
        email="test_rollback_safety@example.com",
        role="user",
        is_active=True,
        is_verified=False,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc)
    )
    db_session.add(healthy_user)
    db_session.commit()
    
    user_exists = db_session.execute(
        select(User).where(User.email == "test_rollback_safety@example.com")
    ).scalar_one_or_none()
    assert user_exists is not None
