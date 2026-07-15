import base64
import time
import logging
import ipaddress
import re
import httpx
from typing import List, Dict, Any, Tuple, Optional
from collections import deque
import threading

from app.services.interfaces.threat_provider import ThreatProviderInterface
from app.core.config import settings
from app.services.cache.in_memory import app_cache

logger = logging.getLogger("app.services.ai.threat_intel.virustotal")

class VTRateLimiter:
    """Thread-safe sliding window rate limiter tracking API calls (4/min, 500/day)."""
    
    def __init__(self):
        self.lock = threading.Lock()
        self.minute_calls = deque()
        self.day_calls = deque()

    def try_acquire(self) -> bool:
        now = time.time()
        with self.lock:
            # Clean expired logs (older than 60s for minute, 86400s for day)
            while self.minute_calls and now - self.minute_calls[0] > 60.0:
                self.minute_calls.popleft()
            while self.day_calls and now - self.day_calls[0] > 86400.0:
                self.day_calls.popleft()

            # Check capacity limits
            if len(self.minute_calls) >= 4 or len(self.day_calls) >= 500:
                return False

            # Consume slot
            self.minute_calls.append(now)
            self.day_calls.append(now)
            return True

# Rate limiter singleton
vt_rate_limiter = VTRateLimiter()

class VirusTotalProvider(ThreatProviderInterface):
    """Production-grade VirusTotal API provider supporting URL, domain, IP, and file hash queries."""
    
    def get_provider_name(self) -> str:
        return "virustotal"

    def _classify_target(self, target: str) -> str:
        """Determines the type of scanning target (hash, ip, url, domain)."""
        target = target.strip()
        
        # 1. SHA-256 pattern check (64 hex characters)
        if re.match(r"^[a-fA-F0-9]{64}$", target):
            return "file"
            
        # 2. IP Address check
        try:
            ipaddress.ip_address(target)
            return "ip"
        except ValueError:
            pass
            
        # 3. URL check
        if target.startswith(("http://", "https://")):
            return "url"
            
        # 4. Fallback to domain
        return "domain"

    def _get_url_identifier(self, url: str) -> str:
        """Computes urlsafe base64 encoded URL ID without padding for VT API v3."""
        return base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")

    def _normalize_response(self, data: Dict[str, Any], target_type: str) -> Dict[str, Any]:
        """Maps and normalizes raw VT v3 attributes into a standard dict format."""
        attributes = data.get("data", {}).get("attributes", {})
        
        # Detections statistics
        stats = attributes.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        
        # Reputation and categories
        reputation = attributes.get("reputation", 0)
        categories = attributes.get("categories", {})
        
        # Format last analysis date (unix timestamp -> string YYYY-MM-DD)
        last_date_ts = attributes.get("last_analysis_date")
        last_date_str = None
        if last_date_ts:
            try:
                last_date_str = time.strftime('%Y-%m-%d', time.gmtime(last_date_ts))
            except Exception:
                pass
                
        return {
            "status": "completed",
            "target_type": target_type,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": harmless,
            "undetected_count": undetected,
            "reputation": reputation,
            "categories": categories,
            "last_analysis_date": last_date_str
        }

    async def analyze_urls(self, urls: List[str], file_hash: Optional[str] = None) -> Dict[str, Any]:
        """Queries targets concurrently using official VirusTotal REST API v3.
        
        Applies local rate limits (4/min, 500/day) and caches results using app_cache.
        """
        results = {}
        api_key = settings.VIRUSTOTAL_API_KEY
        
        # Collect all targets: URLs and optional file hash
        targets_to_scan: List[str] = list(urls)
        if file_hash:
            targets_to_scan.append(file_hash)
            
        if not targets_to_scan:
            return {}
            
        # Check if VT or threat intelligence is disabled, or API key is missing
        if not settings.VIRUSTOTAL_ENABLED or not settings.THREAT_INTELLIGENCE_ENABLED or not api_key:
            logger.info("VirusTotal scan skipped (disabled or API key missing).")
            return {t: {"status": "skipped", "malicious_count": 0} for t in targets_to_scan}

        # Query targets one by one or concurrently (async) using HTTP client
        timeout = settings.VIRUSTOTAL_TIMEOUT
        headers = {"x-apikey": api_key}
        
        async with httpx.AsyncClient(timeout=timeout) as client:
            for target in targets_to_scan:
                cache_key = f"vt:{target}"
                
                # 1. Cache lookup
                cached_data = app_cache.get(cache_key)
                if cached_data is not None:
                    logger.info(f"VirusTotal cache hit for target: {target}")
                    results[target] = cached_data
                    continue
                    
                # 2. Local rate limit check
                if not vt_rate_limiter.try_acquire():
                    logger.warning(f"VirusTotal rate limit reached locally. Skipping lookup for target: {target}")
                    results[target] = {
                        "status": "rate_limited",
                        "malicious_count": 0,
                        "error": "VirusTotal API rate limit reached locally. Scan skipped."
                    }
                    continue
                    
                # 3. Classify target and construct API request URL
                target_type = self._classify_target(target)
                request_url = None
                
                if target_type == "file":
                    request_url = f"https://www.virustotal.com/api/v3/files/{target}"
                elif target_type == "ip":
                    request_url = f"https://www.virustotal.com/api/v3/ip_addresses/{target}"
                elif target_type == "url":
                    url_id = self._get_url_identifier(target)
                    request_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
                elif target_type == "domain":
                    request_url = f"https://www.virustotal.com/api/v3/domains/{target}"
                    
                # 4. Query REST API
                start_time = time.time()
                try:
                    logger.info(f"Querying VirusTotal REST API for target ({target_type}): {target}")
                    response = await client.get(request_url, headers=headers)
                    duration = (time.time() - start_time) * 1000
                    logger.info(f"VirusTotal API responded in {duration:.1f}ms with status code {response.status_code}")
                    
                    if response.status_code == 200:
                        norm_data = self._normalize_response(response.json(), target_type)
                        results[target] = norm_data
                        # Store in cache
                        app_cache.set(cache_key, norm_data, settings.VIRUSTOTAL_CACHE_TTL)
                    elif response.status_code == 404:
                        # For URLs that have never been scanned, fall back to Domain check if possible
                        if target_type == "url":
                            from urllib.parse import urlparse
                            parsed = urlparse(target)
                            domain = parsed.netloc or parsed.path
                            if ":" in domain:
                                domain = domain.split(":")[0]
                                
                            logger.info(f"VirusTotal URL 404. Falling back to domain reputation for: {domain}")
                            domain_cache_key = f"vt:{domain}"
                            cached_domain = app_cache.get(domain_cache_key)
                            
                            if cached_domain is not None:
                                results[target] = cached_domain
                                continue
                                
                            # Query domain on VT
                            domain_url = f"https://www.virustotal.com/api/v3/domains/{domain}"
                            # Re-verify local limit for fallback call
                            if vt_rate_limiter.try_acquire():
                                dom_resp = await client.get(domain_url, headers=headers)
                                if dom_resp.status_code == 200:
                                    norm_data = self._normalize_response(dom_resp.json(), "domain")
                                    results[target] = norm_data
                                    app_cache.set(cache_key, norm_data, settings.VIRUSTOTAL_CACHE_TTL)
                                    app_cache.set(domain_cache_key, norm_data, settings.VIRUSTOTAL_CACHE_TTL)
                                    continue
                                    
                        # Default 404 to completed clean result to avoid continuous scanning
                        clean_data = {
                            "status": "completed",
                            "target_type": target_type,
                            "malicious_count": 0
                        }
                        results[target] = clean_data
                        app_cache.set(cache_key, clean_data, settings.VIRUSTOTAL_CACHE_TTL)
                    elif response.status_code == 429:
                        logger.warning("VirusTotal responded with HTTP 429 rate limit.")
                        results[target] = {
                            "status": "rate_limited",
                            "malicious_count": 0,
                            "error": "VirusTotal API rate limit (429) returned by endpoint."
                        }
                    else:
                        logger.error(f"VirusTotal API error status {response.status_code}: {response.text}")
                        results[target] = {
                            "status": "unavailable",
                            "malicious_count": 0,
                            "error": f"API error status {response.status_code}"
                        }
                except httpx.TimeoutException as te:
                    logger.error(f"VirusTotal timeout query failed for {target}: {str(te)}")
                    results[target] = {
                        "status": "unavailable",
                        "malicious_count": 0,
                        "error": "Timeout occurred"
                    }
                except Exception as e:
                    logger.error(f"VirusTotal query failed for {target}: {str(e)}")
                    results[target] = {
                        "status": "unavailable",
                        "malicious_count": 0,
                        "error": str(e)
                    }
                    
        return results
