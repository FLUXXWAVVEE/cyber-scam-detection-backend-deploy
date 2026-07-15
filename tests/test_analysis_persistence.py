"""
Phase 3.2 Integration Tests — Analysis Persistence, Report Retrieval & Frontend Lifecycle

These tests validate the complete POST→persist→GET workflow to ensure that:
1. Every scan request is persisted atomically before the response is returned.
2. The returned analysis_id is immediately retrievable via GET /api/v1/analyses/{analysis_id}.
3. Anonymous scan results are accessible without authentication (frontend use-case).
4. Authenticated scan results are ownership-isolated.
5. Analysis ID consistency is maintained throughout the entire request lifecycle.
6. Phase 3 runtime inference fields (prediction_domain, model_version, reasons, etc.)
   are correctly round-tripped through the persistence layer.
7. GET returns 404 only when the analysis truly does not exist.
"""
import uuid
import pytest
from datetime import datetime, timezone
from unittest.mock import patch, MagicMock
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from fastapi.testclient import TestClient

from app.db.base import Base
from app.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
from app.repositories.in_memory import InMemoryAnalysisRepository
from app.schemas.analysis import AnalysisResponse, ThreatIntelReport, IndicatorMatch
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.core.exceptions import ResourceNotFoundException

# ───────────────────────────────────────────────────
# Fixtures
# ───────────────────────────────────────────────────

TEST_DB_URL = "sqlite:///:memory:"


@pytest.fixture(name="db_session")
def fixture_db_session():
    """Fresh isolated in-memory SQLite session for each test."""
    engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


def _make_completed_response(
    *,
    analysis_id: str = None,
    request_id: str = None,
    input_type: InputType = InputType.SMS,
    prediction: str = "scam",
    risk_score: int = 82,
    risk_level: str = "high",
    prediction_domain: str = "TEXT_SCAM",
    model_version: str = "v2.1.0",
    experiment_id: str = "exp_abc123",
    reasons: list = None,
    risk_contributors: list = None,
    weights_used: dict = None,
    recommendations: list = None,
    user_id: str = None,
) -> AnalysisResponse:
    """Helper factory — creates a realistic completed AnalysisResponse."""
    return AnalysisResponse(
        analysis_id=analysis_id or str(uuid.uuid4()),
        request_id=request_id or str(uuid.uuid4()),
        status=AnalysisStatus.COMPLETED,
        input_type=input_type,
        prediction=prediction,
        risk_level=risk_level,
        risk_score=risk_score,
        ml_confidence=75,
        indicator_score=35,
        threat_score=0,
        ocr_confidence=None,
        summary="Scam indicators detected.",
        indicators=[
            IndicatorMatch(
                type="urgency",
                label="Urgency Language",
                severity="high",
                evidence="transfer funds immediately",
            )
        ],
        threat_intelligence=ThreatIntelReport(
            status=ComponentStatusState.COMPLETED,
            providers={},
            urls=[],
        ),
        extracted_text="Transfer funds immediately to claim your prize.",
        recommendations=recommendations if recommendations is not None else ["Do not click links.", "Verify the sender."],
        warnings=[],
        component_statuses={
            "validation": ComponentStatusState.COMPLETED,
            "ocr": ComponentStatusState.SKIPPED,
            "nlp": ComponentStatusState.COMPLETED,
            "features": ComponentStatusState.COMPLETED,
            "ml": ComponentStatusState.COMPLETED,
            "indicators": ComponentStatusState.COMPLETED,
            "threat_intelligence": ComponentStatusState.SKIPPED,
            "risk_scoring": ComponentStatusState.COMPLETED,
            "explanation": ComponentStatusState.COMPLETED,
            "recommendations": ComponentStatusState.COMPLETED,
        },
        created_at=datetime.now(timezone.utc),
        is_mock=False,
        prediction_domain=prediction_domain,
        model_version=model_version,
        experiment_id=experiment_id,
        reasons=reasons if reasons is not None else ["Urgency language detected.", "Financial bait detected."],
        risk_contributors=risk_contributors if risk_contributors is not None else ["rules", "ml"],
        weights_used=weights_used if weights_used is not None else {"ml": 0.5, "rules": 0.4, "threat": 0.1},
        qr_payload=None,
        user_id=user_id,
    )


# ───────────────────────────────────────────────────
# Unit Tests — SQLAlchemy Repository Round-Trip
# ───────────────────────────────────────────────────

class TestSQLAlchemyPersistenceRoundTrip:
    """Validate that every field written by save() is exactly restored by get_by_id()."""

    def test_save_and_get_returns_matching_analysis_id(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response()
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None
        assert retrieved.analysis_id == response.analysis_id

    def test_save_and_get_restores_prediction_and_risk(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(prediction="scam", risk_score=82, risk_level="high")
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.prediction == "scam"
        assert retrieved.risk_score == 82
        assert retrieved.risk_level == "high"

    def test_save_and_get_restores_prediction_domain(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(prediction_domain="TEXT_SCAM")
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.prediction_domain == "TEXT_SCAM"

    def test_save_and_get_restores_model_version(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(model_version="v2.1.0")
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.model_version == "v2.1.0"

    def test_save_and_get_restores_experiment_id(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(experiment_id="exp_abc123")
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.experiment_id == "exp_abc123"

    def test_save_and_get_restores_reasons(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        reasons = ["Urgency language detected.", "Financial bait detected."]
        response = _make_completed_response(reasons=reasons)
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.reasons == reasons

    def test_save_and_get_restores_risk_contributors(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        contributors = ["rules", "ml"]
        response = _make_completed_response(risk_contributors=contributors)
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.risk_contributors == contributors

    def test_save_and_get_restores_weights_used(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        weights = {"ml": 0.5, "rules": 0.4, "threat": 0.1}
        response = _make_completed_response(weights_used=weights)
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.weights_used == weights

    def test_save_and_get_restores_recommendations(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        recs = ["Do not click links.", "Verify the sender.", "Block the sender."]
        response = _make_completed_response(recommendations=recs)
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.recommendations == recs

    def test_save_and_get_restores_component_statuses(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response()
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.component_statuses["validation"] == ComponentStatusState.COMPLETED
        assert retrieved.component_statuses["ocr"] == ComponentStatusState.SKIPPED
        assert retrieved.component_statuses["ml"] == ComponentStatusState.COMPLETED

    def test_non_uuid_request_id_is_handled_gracefully(self, db_session):
        """Non-UUID request_id strings must not cause ValueError during save()."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(request_id="req-non-uuid-string-value")
        # Should not raise
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None
        # request_id stored as NULL when not a valid UUID
        assert retrieved.request_id in ("unknown", None, "req-non-uuid-string-value")

    def test_get_by_id_returns_none_for_missing(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        result = repo.get_by_id(str(uuid.uuid4()))
        assert result is None

    def test_get_by_id_returns_none_for_invalid_uuid(self, db_session):
        repo = SQLAlchemyAnalysisRepository(db_session)
        result = repo.get_by_id("not-a-valid-uuid")
        assert result is None

    def test_user_id_assignment_persisted(self, db_session):
        """User ID must survive round-trip to support ownership isolation."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        user_id = str(uuid.uuid4())
        response = _make_completed_response()
        repo.save(response, user_id=user_id)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.user_id == user_id

    def test_anonymous_analysis_has_no_user_id(self, db_session):
        """Anonymous scans (no user_id) must be retrievable."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response()
        repo.save(response, user_id=None)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None
        assert retrieved.user_id is None

    def test_save_url_domain_analysis(self, db_session):
        """URL_PHISHING domain analyses must persist correctly."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(
            input_type=InputType.URL,
            prediction_domain="URL_PHISHING",
            prediction="scam",
        )
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.prediction_domain == "URL_PHISHING"
        assert retrieved.input_type == InputType.URL

    def test_empty_phase3_lists_round_trip(self, db_session):
        """Empty lists and dicts for Phase 3 fields must not cause errors."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response(
            reasons=[],
            risk_contributors=[],
            weights_used={},
            recommendations=[],
        )
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved.reasons == []
        assert retrieved.risk_contributors == []
        assert retrieved.weights_used == {}
        assert retrieved.recommendations == []

    def test_invalid_user_id_uuid_graceful_handling(self, db_session):
        """Invalid UUID string in user_id should be handled gracefully and stored as NULL."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response()
        # This should not raise a ValueError and should succeed
        repo.save(response, user_id="not-a-valid-uuid-user")
        
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None
        assert retrieved.user_id is None

    def test_persistence_failure_propagation(self):
        """Failure in repository database operations must propagate a DatabaseOperationFailed exception."""
        from app.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
        from app.core.exceptions import DatabaseOperationFailed
        from sqlalchemy.exc import IntegrityError
        
        # Create a mock session that raises IntegrityError on commit
        mock_db = MagicMock()
        mock_db.commit.side_effect = IntegrityError("mock statement", "mock params", "mock orig")
        
        repo = SQLAlchemyAnalysisRepository(mock_db)
        response = _make_completed_response()
        
        with pytest.raises(DatabaseOperationFailed) as exc_info:
            repo.save(response)
        
        assert exc_info.value.status_code == 500
        assert "Failed to write analysis record to SQL database." in exc_info.value.message
        assert exc_info.value.details is not None
        assert exc_info.value.details["exception_type"] == "IntegrityError"

    def test_rollback_on_failure(self):
        """Verify transaction rollback is explicitly called upon database operation failure."""
        from app.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
        from app.core.exceptions import DatabaseOperationFailed
        from sqlalchemy.exc import OperationalError
        
        mock_db = MagicMock()
        mock_db.commit.side_effect = OperationalError("mock statement", "mock params", "mock orig")
        
        repo = SQLAlchemyAnalysisRepository(mock_db)
        response = _make_completed_response()
        
        with pytest.raises(DatabaseOperationFailed):
            repo.save(response)
            
        mock_db.rollback.assert_called_once()

    def test_missing_optional_fields_persistence(self, db_session):
        """Saving a response with None for optional fields should round-trip correctly."""
        repo = SQLAlchemyAnalysisRepository(db_session)
        response = _make_completed_response()
        response.prediction_domain = None
        response.model_version = None
        response.experiment_id = None
        response.reasons = None
        response.risk_contributors = None
        response.weights_used = None
        response.recommendations = None
        response.user_id = None
        
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None
        assert retrieved.prediction_domain is None
        assert retrieved.model_version is None
        assert retrieved.experiment_id is None
        assert retrieved.reasons == []
        assert retrieved.risk_contributors == []
        assert retrieved.weights_used == {}
        assert retrieved.recommendations == []



# ───────────────────────────────────────────────────
# Unit Tests — In-Memory Repository Round-Trip
# ───────────────────────────────────────────────────

class TestInMemoryPersistenceRoundTrip:
    """Validate InMemoryAnalysisRepository supports the same Phase 3.2 contract."""

    def test_save_and_get_roundtrip(self):
        repo = InMemoryAnalysisRepository()
        response = _make_completed_response()
        repo.save(response)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None
        assert retrieved.analysis_id == response.analysis_id
        assert retrieved.prediction == "scam"
        assert retrieved.prediction_domain == "TEXT_SCAM"
        assert retrieved.model_version == "v2.1.0"
        assert retrieved.reasons == ["Urgency language detected.", "Financial bait detected."]
        assert retrieved.recommendations == ["Do not click links.", "Verify the sender."]

    def test_get_missing_returns_none(self):
        repo = InMemoryAnalysisRepository()
        assert repo.get_by_id(str(uuid.uuid4())) is None

    def test_anonymous_analysis_accessible(self):
        repo = InMemoryAnalysisRepository()
        response = _make_completed_response()
        repo.save(response, user_id=None)
        retrieved = repo.get_by_id(response.analysis_id)
        assert retrieved is not None


# ───────────────────────────────────────────────────
# Integration Tests — Full HTTP Lifecycle via TestClient
# ───────────────────────────────────────────────────

@pytest.fixture(scope="module")
def http_client():
    """Module-scoped TestClient using the app's in-memory SQLite DB."""
    from tests.conftest import client as _client
    # Re-use the module-scoped client fixture
    return None  # Will use the conftest fixture below


class TestAnalysisPersistenceHTTPLifecycle:
    """
    End-to-end tests validating the frontend report lifecycle:
      POST /scan/text → 201 + analysis_id
      GET  /analyses/{analysis_id} → 200 + full report
    """

    def test_scan_text_returns_201_with_analysis_id(self, client):
        """POST /api/v1/scan/text must return 201 and a valid analysis_id UUID."""
        resp = client.post(
            "/api/v1/scan/text",
            json={"content": "You have won a lottery prize. Click now to claim your ₹25 lakh reward."},
        )
        assert resp.status_code == 201
        body = resp.json()
        assert "analysis_id" in body
        # Validate it is a proper UUID
        uuid.UUID(body["analysis_id"])

    def test_scan_text_analysis_id_is_retrievable(self, client):
        """GET /api/v1/analyses/{id} must return 200 immediately after POST."""
        # POST
        post_resp = client.post(
            "/api/v1/scan/text",
            json={"content": "Urgent: Your bank account is at risk. Verify immediately."},
        )
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        # GET — the core frontend lifecycle
        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200, (
            f"Expected 200 after POST but got {get_resp.status_code}. "
            f"Body: {get_resp.text}"
        )

    def test_retrieved_analysis_id_matches_posted(self, client):
        """The analysis_id returned by GET must exactly match the one from POST."""
        post_resp = client.post(
            "/api/v1/scan/text",
            json={"content": "KYC update required to avoid account suspension immediately."},
        )
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["analysis_id"] == analysis_id

    def test_retrieved_analysis_contains_prediction(self, client):
        """GET response must contain a non-null prediction field when AI pipeline is active.
        In test mode (ML_ENABLED=False), prediction may be None (not_implemented status).
        The field must exist and the risk_score / risk_level must be present.
        """
        post_resp = client.post(
            "/api/v1/scan/text",
            json={"content": "Transfer \u20b95000 urgently to the given UPI ID to unlock your prize."},
        )
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        body = get_resp.json()
        # The fields must exist in the response (prediction may be None in test mode when ML is off)
        assert "prediction" in body
        assert "risk_score" in body
        assert "risk_level" in body
        assert "analysis_id" in body

    def test_scan_url_analysis_is_retrievable(self, client):
        """POST /scan/url → analysis_id → GET must return 200."""
        post_resp = client.post(
            "/api/v1/scan/url",
            json={"url": "http://suspicious-phishing-login.example.com/secure/verify"},
        )
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["analysis_id"] == analysis_id

    def test_get_nonexistent_analysis_returns_404(self, client):
        """GET with a random UUID must return 404, not 500."""
        fake_id = str(uuid.uuid4())
        resp = client.get(f"/api/v1/analyses/{fake_id}")
        assert resp.status_code == 404

    def test_get_invalid_analysis_id_returns_404(self, client):
        """GET with a non-UUID analysis_id must return 404."""
        resp = client.get("/api/v1/analyses/not-a-valid-uuid-at-all")
        assert resp.status_code == 404

    def test_anonymous_scan_is_retrievable_without_auth(self, client):
        """Anonymous scans (no Authorization header) must be retrievable without auth."""
        post_resp = client.post(
            "/api/v1/scan/text",
            json={"content": "Your account will be blocked unless you verify your OTP immediately."},
        )
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        # GET without any Authorization header
        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200, (
            f"Anonymous scan should be retrievable without auth but got {get_resp.status_code}"
        )

    def test_retrieved_report_contains_phase3_fields(self, client):
        """GET response must include Phase 3 runtime inference fields."""
        post_resp = client.post(
            "/api/v1/scan/text",
            json={"content": "Claim your prize now. Transfer money to receive your bonus reward."},
        )
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        body = get_resp.json()
        # prediction_domain should be populated by the routing engine
        assert "prediction_domain" in body
        # risk_contributors, weights_used, reasons should be present (may be empty lists)
        assert "risk_contributors" in body
        assert "weights_used" in body
        assert "reasons" in body
        assert isinstance(body["risk_contributors"], list)
        assert isinstance(body["weights_used"], dict)
        assert isinstance(body["reasons"], list)

    def test_multiple_scans_each_independently_retrievable(self, client):
        """Multiple sequential scans must each be stored and retrieved independently."""
        ids = []
        messages = [
            "Lottery prize: click here to claim your reward.",
            "Your OTP is 123456. Do not share with anyone.",
            "KYC update required to avoid suspension of your account immediately.",
        ]
        for msg in messages:
            resp = client.post("/api/v1/scan/text", json={"content": msg})
            assert resp.status_code == 201
            ids.append(resp.json()["analysis_id"])

        # Verify each ID is independently retrievable
        for aid in ids:
            get_resp = client.get(f"/api/v1/analyses/{aid}")
            assert get_resp.status_code == 200, (
                f"analysis_id {aid} should be retrievable but got {get_resp.status_code}"
            )
            assert get_resp.json()["analysis_id"] == aid

    def test_post_response_and_get_response_are_consistent(self, client):
        """The risk_score and prediction in POST response must match GET response."""
        post_resp = client.post(
            "/api/v1/scan/text",
            json={"content": "Transfer funds immediately. This is a limited time offer."},
        )
        assert post_resp.status_code == 201
        post_body = post_resp.json()
        analysis_id = post_body["analysis_id"]

        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        get_body = get_resp.json()

        # Core fields must match between POST and GET
        assert get_body["prediction"] == post_body["prediction"]
        assert get_body["risk_score"] == post_body["risk_score"]
        assert get_body["risk_level"] == post_body["risk_level"]

    def test_analyses_text_endpoint_lifecycle(self, client):
        """Verify the full POST /analyses/text -> Persist -> GET /analyses/{id} round-trip."""
        post_resp = client.post(
            "/api/v1/analyses/text",
            json={
                "input_type": "sms",
                "content": "ALERT: Your credit card payment is due immediately. Visit http://pay-card.com to pay now."
            }
        )
        assert post_resp.status_code == 201
        body = post_resp.json()
        assert "analysis_id" in body
        analysis_id = body["analysis_id"]

        get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        get_body = get_resp.json()
        assert get_body["analysis_id"] == analysis_id
        assert get_body["prediction"] == body["prediction"]
        assert get_body["risk_score"] == body["risk_score"]



