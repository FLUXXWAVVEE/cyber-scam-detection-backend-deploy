import pytest
import time
from unittest.mock import AsyncMock, patch, MagicMock
import httpx

from app.core.config import settings
from app.services.ai.threat_intel.virustotal import VirusTotalProvider, vt_rate_limiter
from app.services.cache.in_memory import app_cache

@pytest.fixture(autouse=True)
def clean_globals_and_cache():
    """Reset settings, global app_cache and vt_rate_limiter logs before/after each test."""
    app_cache.clear()
    with vt_rate_limiter.lock:
        vt_rate_limiter.minute_calls.clear()
        vt_rate_limiter.day_calls.clear()
    
    # Save original settings
    orig_vt_enabled = settings.VIRUSTOTAL_ENABLED
    orig_threat_enabled = settings.THREAT_INTELLIGENCE_ENABLED
    orig_api_key = settings.VIRUSTOTAL_API_KEY
    orig_timeout = settings.VIRUSTOTAL_TIMEOUT
    
    settings.VIRUSTOTAL_ENABLED = True
    settings.THREAT_INTELLIGENCE_ENABLED = True
    settings.VIRUSTOTAL_API_KEY = "test_vt_api_key_12345"
    settings.VIRUSTOTAL_TIMEOUT = 3.0
    
    yield
    
    # Restore settings
    settings.VIRUSTOTAL_ENABLED = orig_vt_enabled
    settings.THREAT_INTELLIGENCE_ENABLED = orig_threat_enabled
    settings.VIRUSTOTAL_API_KEY = orig_api_key
    settings.VIRUSTOTAL_TIMEOUT = orig_timeout
    app_cache.clear()


@pytest.mark.asyncio
async def test_benign_url_lookup():
    """Test lookup of a safe/harmless URL."""
    provider = VirusTotalProvider()
    url = "https://safe.example.com"
    
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 70,
                    "undetected": 5
                },
                "reputation": 50,
                "last_analysis_date": 1782390400,
                "categories": {"Forcepoint": "safe"}
            }
        }
    }
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response
        
        results = await provider.analyze_urls([url])
        
        assert url in results
        res = results[url]
        assert res["status"] == "completed"
        assert res["malicious_count"] == 0
        assert res["harmless_count"] == 70
        assert res["reputation"] == 50
        assert res["last_analysis_date"] == "2026-06-25"  # matches 1782390400 timestamp
        mock_get.assert_called_once()


@pytest.mark.asyncio
async def test_known_phishing_url_lookup():
    """Test lookup of a dangerous URL with multiple engine flags."""
    provider = VirusTotalProvider()
    url = "http://phishing-scam-site.com"
    
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 22,
                    "suspicious": 1,
                    "harmless": 20,
                    "undetected": 10
                },
                "reputation": -55,
                "last_analysis_date": 1782390400
            }
        }
    }
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response
        
        results = await provider.analyze_urls([url])
        
        assert url in results
        res = results[url]
        assert res["status"] == "completed"
        assert res["malicious_count"] == 22
        assert res["reputation"] == -55


@pytest.mark.asyncio
async def test_timeout_handling():
    """Test that timeouts lead to unavailable status instead of failure."""
    provider = VirusTotalProvider()
    url = "https://timeout.example.com"
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = httpx.TimeoutException("Connection timed out")
        
        results = await provider.analyze_urls([url])
        
        assert url in results
        res = results[url]
        assert res["status"] == "unavailable"
        assert res["malicious_count"] == 0
        assert "Timeout" in res["error"]


@pytest.mark.asyncio
async def test_cache_behavior():
    """Verify that cached URL results are served without triggering VT API client queries."""
    provider = VirusTotalProvider()
    url = "https://cached.example.com"
    
    # Store directly in global app_cache
    app_cache.set(
        f"vt:{url}",
        {
            "status": "completed",
            "malicious_count": 9,
            "reputation": -10
        },
        settings.VIRUSTOTAL_CACHE_TTL
    )
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        results = await provider.analyze_urls([url])
        
        assert url in results
        res = results[url]
        assert res["status"] == "completed"
        assert res["malicious_count"] == 9
        # Should not have called the API
        mock_get.assert_not_called()


@pytest.mark.asyncio
async def test_rate_limiting():
    """Assert that local throttler returns rate_limited status once limit is reached."""
    provider = VirusTotalProvider()
    url1 = "https://lim1.com"
    url2 = "https://lim2.com"
    url3 = "https://lim3.com"
    url4 = "https://lim4.com"
    url5 = "https://lim5.com"
    
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}
    }
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response
        
        # Call 5 times. The 5th lookup should get rate limited immediately without sleeping!
        results = await provider.analyze_urls([url1, url2, url3, url4, url5])
        
        assert results[url1]["status"] == "completed"
        assert results[url2]["status"] == "completed"
        assert results[url3]["status"] == "completed"
        assert results[url4]["status"] == "completed"
        assert results[url5]["status"] == "rate_limited"
        
        # API should only be called 4 times
        assert mock_get.call_count == 4


@pytest.mark.asyncio
async def test_missing_api_key():
    """Verify that scan skips when API key is missing."""
    settings.VIRUSTOTAL_API_KEY = None
    provider = VirusTotalProvider()
    url = "https://nokey.example.com"
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        results = await provider.analyze_urls([url])
        
        assert url in results
        assert results[url]["status"] == "skipped"
        mock_get.assert_not_called()


@pytest.mark.asyncio
async def test_hash_lookup():
    """Test lookup of binary file hash."""
    provider = VirusTotalProvider()
    file_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 14,
                    "suspicious": 0,
                    "harmless": 50,
                    "undetected": 2
                },
                "reputation": -20,
                "last_analysis_date": 1782390400
            }
        }
    }
    
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response
        
        results = await provider.analyze_urls([], file_hash=file_hash)
        
        assert file_hash in results
        res = results[file_hash]
        assert res["status"] == "completed"
        assert res["target_type"] == "file"
        assert res["malicious_count"] == 14
        mock_get.assert_called_once_with(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": "test_vt_api_key_12345"}
        )
