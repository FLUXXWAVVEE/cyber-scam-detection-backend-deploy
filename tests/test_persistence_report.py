import pytest
import json
import uuid
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.analysis import Analysis
from app.db.models.extracted_url import ExtractedUrl
from app.db.models.threat_intelligence import ThreatIntelligenceResult
from app.schemas.common import ComponentStatusState


@pytest.fixture(autouse=True)
def setup_test_settings(monkeypatch):
    """Enable threat intelligence and mock key in environment and settings."""
    monkeypatch.setenv("THREAT_INTELLIGENCE_ENABLED", "True")
    monkeypatch.setenv("VIRUSTOTAL_ENABLED", "True")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test_persistence_key")
    monkeypatch.setenv("DATABASE_ENABLED", "True")

    monkeypatch.setattr(settings, "THREAT_INTELLIGENCE_ENABLED", True)
    monkeypatch.setattr(settings, "VIRUSTOTAL_ENABLED", True)
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "test_persistence_key")
    monkeypatch.setattr(settings, "DATABASE_ENABLED", True)

    # Mock VT rate limiter to always permit lookup calls during testing
    from app.services.ai.threat_intel.virustotal import vt_rate_limiter
    monkeypatch.setattr(vt_rate_limiter, "try_acquire", lambda: True)


@pytest.fixture(name="client")
def fixture_client():
    """Provides a fresh isolated TestClient instance specifically for persistence tests."""
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db_session():
    """Provides a session linked to the test application's database."""
    from app.db.session import SessionLocal
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.mark.asyncio
async def test_threat_intelligence_persistence_lifecycle(client: TestClient, db_session: Session):
    """Regression test validating the complete persistence round-trip of Threat Intelligence."""
    url = "https://suspicious-target.net/login"
    
    # Mock VirusTotal API request
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 18,
                    "suspicious": 2,
                    "harmless": 40,
                    "undetected": 15
                },
                "reputation": -30,
                "last_analysis_date": 1782390400,
                "categories": {
                    "Sophos": "phishing",
                    "Webroot": "phishing"
                }
            }
        }
    }
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response
        
        # 1. Perform POST scan request
        post_response = client.post("/api/v1/scan/url", json={"url": url})
        assert post_response.status_code == 201
        post_data = post_response.json()
        
        # Assert Threat Intelligence was generated in POST response
        assert "threat_intelligence" in post_data
        ti_post = post_data["threat_intelligence"]
        assert ti_post["status"] == "completed"
        assert len(ti_post["urls"]) == 1
        assert ti_post["urls"][0]["url"] == url
        assert ti_post["urls"][0]["virustotal_malicious_count"] == 18
        
        vt_prov_post = ti_post["providers"]["virustotal"]
        assert vt_prov_post["status"] == "completed"
        
        vt_details_post = vt_prov_post["details"][url]
        assert vt_details_post["malicious_count"] == 18
        assert vt_details_post["suspicious_count"] == 2
        assert vt_details_post["reputation"] == -30
        assert vt_details_post["last_analysis_date"] == "2026-06-25"
        assert vt_details_post["categories"]["Sophos"] == "phishing"
        
        # Assert that 'raw_response' was stripped from POST response to respect clean output
        assert "raw_response" not in vt_details_post
        
        analysis_id = post_data["analysis_id"]
        analysis_uuid = uuid.UUID(analysis_id)
        
        # 2. Check Database Storage Directly
        # Assert database rows exist in relational tables
        db_urls = db_session.query(ExtractedUrl).filter(ExtractedUrl.analysis_id == analysis_uuid).all()
        assert len(db_urls) == 1
        assert db_urls[0].url == url
        
        # Query only VirusTotal result
        db_results = db_session.query(ThreatIntelligenceResult).filter(
            ThreatIntelligenceResult.analysis_id == analysis_uuid,
            ThreatIntelligenceResult.provider == "virustotal"
        ).all()
        
        assert len(db_results) == 1
        ti_row = db_results[0]
        assert ti_row.provider == "virustotal"
        assert ti_row.status == "completed"
        assert ti_row.malicious_count == 18
        assert ti_row.suspicious_count == 2
        assert ti_row.reputation_score == -30
        
        # Verify stored response_metadata does not have 'raw_response' (only normalized data persisted)
        assert "raw_response" not in ti_row.response_metadata[url]
        assert ti_row.response_metadata[url]["malicious_count"] == 18
        assert ti_row.response_metadata[url]["categories"]["Sophos"] == "phishing"
        
        # 3. Perform GET report request
        get_response = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_response.status_code == 200
        get_data = get_response.json()
        
        # Assert GET data is completely identical to POST data for threat intelligence
        ti_get = get_data["threat_intelligence"]
        assert ti_get["status"] == "completed"
        assert len(ti_get["urls"]) == 1
        assert ti_get["urls"][0]["url"] == url
        assert ti_get["urls"][0]["virustotal_malicious_count"] == 18
        
        vt_prov_get = ti_get["providers"]["virustotal"]
        assert vt_prov_get["status"] == "completed"
        
        vt_details_get = vt_prov_get["details"][url]
        assert vt_details_get["malicious_count"] == 18
        assert vt_details_get["suspicious_count"] == 2
        assert vt_details_get["reputation"] == -30
        assert vt_details_get["last_analysis_date"] == "2026-06-25"
        assert vt_details_get["categories"]["Sophos"] == "phishing"
        
        # 4. Perform second GET request to verify consecutiveness
        get_response_2 = client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_response_2.status_code == 200
        get_data_2 = get_response_2.json()
        assert get_data_2["threat_intelligence"] == ti_get
