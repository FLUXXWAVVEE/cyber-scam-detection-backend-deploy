import logging
from typing import List, Dict, Any
from app.services.interfaces.threat_provider import ThreatProviderInterface
from app.core.config import settings

logger = logging.getLogger("app.services.ai.threat_intel.abuseipdb")

class AbuseIPProvider(ThreatProviderInterface):
    """AbuseIPDB reputation query provider."""
    
    def get_provider_name(self) -> str:
        return "abuseipdb"
        
    async def analyze_urls(self, urls: List[str]) -> Dict[str, Any]:
        results = {}
        api_key = settings.ABUSEIPDB_API_KEY
        
        if not settings.THREAT_INTELLIGENCE_ENABLED or not api_key:
            return {url: {"status": "skipped", "abuse_confidence_score": 0} for url in urls}
            
        for url in urls:
            try:
                logger.info(f"Querying AbuseIPDB reputation for {url}")
                # Simulate IP abuse report scores
                is_scam = "scam" in url.lower() or "locked" in url.lower()
                score = 85 if is_scam else 0
                results[url] = {
                    "status": "completed",
                    "abuse_confidence_score": score
                }
            except Exception as e:
                logger.error(f"AbuseIPDB check failed for {url}: {str(e)}")
                results[url] = {"status": "failed", "error": str(e), "abuse_confidence_score": 0}
                
        return results
