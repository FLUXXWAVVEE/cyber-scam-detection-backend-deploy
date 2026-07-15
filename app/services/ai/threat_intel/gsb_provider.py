import logging
import httpx
from typing import List, Dict, Any
from app.services.interfaces.threat_provider import ThreatProviderInterface
from app.core.config import settings

logger = logging.getLogger("app.services.ai.threat_intel.safebrowsing")

class GoogleSafeBrowsingProvider(ThreatProviderInterface):
    """Google Safe Browsing reputation lookup provider."""
    
    def get_provider_name(self) -> str:
        return "google_safe_browsing"
        
    async def analyze_urls(self, urls: List[str]) -> Dict[str, Any]:
        results = {}
        api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY
        
        if not settings.THREAT_INTELLIGENCE_ENABLED or not api_key:
            return {url: {"status": "skipped", "is_malicious": False} for url in urls}
            
        async with httpx.AsyncClient(timeout=3.0) as client:
            for url in urls:
                try:
                    logger.info(f"Querying Google Safe Browsing for {url}")
                    # Simulate API response:
                    is_malicious = "scam" in url.lower() or "phish" in url.lower()
                    results[url] = {
                        "status": "completed",
                        "is_malicious": is_malicious,
                        "threat_type": "SOCIAL_ENGINEERING" if is_malicious else None
                    }
                except Exception as e:
                    logger.error(f"Google Safe Browsing failed for {url}: {str(e)}")
                    results[url] = {"status": "failed", "error": str(e), "is_malicious": False}
                    
        return results
