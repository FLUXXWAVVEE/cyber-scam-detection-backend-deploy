import pytest
from app.services.ai.threat_intel.aggregator import ThreatIntelligenceAggregator
from app.schemas.common import ComponentStatusState

@pytest.mark.asyncio
async def test_threat_aggregator_no_urls():
    agg = ThreatIntelligenceAggregator()
    report, score = await agg.analyze_urls_async([])
    assert report.status == ComponentStatusState.SKIPPED
    assert score == 0

@pytest.mark.asyncio
async def test_threat_aggregator_with_urls(monkeypatch):
    # Enable threat intelligence in settings for testing
    from app.core.config import settings
    monkeypatch.setattr(settings, "THREAT_INTELLIGENCE_ENABLED", True)
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "dummy-key")
    
    agg = ThreatIntelligenceAggregator()
    report, score = await agg.analyze_urls_async(["http://scam-site.com"])
    assert report.status == ComponentStatusState.COMPLETED
    # The URL has 'scam' in it, so score should be triggered
    assert score > 0
    assert len(report.urls) == 1
    assert report.urls[0].url == "http://scam-site.com"
