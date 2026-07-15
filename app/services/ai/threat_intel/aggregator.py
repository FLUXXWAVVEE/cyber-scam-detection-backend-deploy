import logging
import asyncio
from typing import List, Dict, Any, Tuple, Optional
from app.schemas.analysis import ThreatIntelReport, ThreatProviderDetail, ThreatUrlDetail
from app.schemas.common import ComponentStatusState
from app.services.interfaces.threat_intelligence import ThreatIntelligenceServiceInterface
from app.services.interfaces.threat_provider import ThreatProviderInterface
from app.services.ai.threat_intel.vt_provider import VirusTotalProvider
from app.services.ai.threat_intel.gsb_provider import GoogleSafeBrowsingProvider
from app.services.ai.threat_intel.phishtank_provider import PhishTankProvider
from app.services.ai.threat_intel.urlhaus_provider import URLHausProvider
from app.services.ai.threat_intel.whois_provider import WhoisProvider
from app.services.ai.threat_intel.dns_provider import DnsProvider
from app.services.ai.threat_intel.ssl_provider import SslProvider
from app.services.ai.threat_intel.abuseip_provider import AbuseIPProvider

logger = logging.getLogger("app.services.ai.threat_intel.aggregator")

class ThreatIntelligenceAggregator(ThreatIntelligenceServiceInterface):
    """Orchestrates queries across multiple Threat Intelligence providers concurrently."""
    
    def __init__(self, providers: List[ThreatProviderInterface] = None):
        if providers is not None:
            self.providers = providers
        else:
            self.providers = [
                VirusTotalProvider(),
                GoogleSafeBrowsingProvider(),
                PhishTankProvider(),
                URLHausProvider(),
                WhoisProvider(),
                DnsProvider(),
                SslProvider(),
                AbuseIPProvider()
            ]
            
    async def analyze_urls_async(self, urls: List[str], file_hash: Optional[str] = None) -> Tuple[ThreatIntelReport, int]:
        """Queries all providers concurrently and returns an aggregated ThreatIntelReport and threat score.
        
        Degrades gracefully if individual providers fail or timeout.
        """
        if not urls and not file_hash:
            return ThreatIntelReport(
                status=ComponentStatusState.SKIPPED,
                providers={},
                urls=[]
            ), 0
            
        provider_details: Dict[str, ThreatProviderDetail] = {}
        url_details_map: Dict[str, Dict[str, Any]] = {
            url: {
                "url": url,
                "domain_age_days": None,
                "virustotal_malicious_count": 0,
                "whois_status": "ACTIVE"
            } for url in urls
        }
        if file_hash:
            url_details_map[file_hash] = {
                "url": file_hash,
                "domain_age_days": None,
                "virustotal_malicious_count": 0,
                "whois_status": "ACTIVE"
            }
        
        # Dispatch provider tasks concurrently
        tasks = []
        for provider in self.providers:
            tasks.append(self._run_provider_safe(provider, urls, file_hash))
            
        results = await asyncio.gather(*tasks)
        
        completed_count = 0
        failed_count = 0
        skipped_count = 0
        rate_limited_count = 0
        
        for name, provider_res, status in results:
            if status == "completed":
                completed_count += 1
                
                # Check if this provider returned a rate_limited status
                is_rate_limited = False
                if provider_res:
                    if any(v.get("status") == "rate_limited" for v in provider_res.values()):
                        is_rate_limited = True
                        
                if is_rate_limited:
                    provider_details[name] = ThreatProviderDetail(
                        status=ComponentStatusState.RATE_LIMITED,
                        details=provider_res
                    )
                else:
                    provider_details[name] = ThreatProviderDetail(
                        status=ComponentStatusState.COMPLETED,
                        details=provider_res
                    )
                    
                # Map metrics into URL records
                for target, metrics in provider_res.items():
                    if metrics.get("status") == "completed":
                        if name == "virustotal":
                            if target in url_details_map:
                                url_details_map[target]["virustotal_malicious_count"] = metrics.get("malicious_count", 0)
                        elif name == "whois":
                            if target in url_details_map:
                                url_details_map[target]["domain_age_days"] = metrics.get("domain_age_days")
                                url_details_map[target]["whois_status"] = metrics.get("whois_status", "ACTIVE")
            elif status == "skipped":
                skipped_count += 1
                provider_details[name] = ThreatProviderDetail(
                    status=ComponentStatusState.SKIPPED,
                    details=None
                )
            else:
                failed_count += 1
                provider_details[name] = ThreatProviderDetail(
                    status=ComponentStatusState.FAILED,
                    details=None
                )
                
        # Determine aggregate status
        if failed_count == 0 and skipped_count == 0:
            agg_status = ComponentStatusState.COMPLETED
        elif completed_count > 0:
            # If VT itself was rate-limited and it was our only active provider result, mark report as rate-limited
            if len(provider_details) == 1 and list(provider_details.values())[0].status == ComponentStatusState.RATE_LIMITED:
                agg_status = ComponentStatusState.RATE_LIMITED
            else:
                agg_status = ComponentStatusState.COMPLETED
        elif skipped_count > 0:
            agg_status = ComponentStatusState.SKIPPED
        else:
            agg_status = ComponentStatusState.FAILED
            
        # Compile URLs details list
        url_details_list = [ThreatUrlDetail(**val) for val in url_details_map.values()]

        
        # Calculate threat score contribution (0-100)
        # Based on young domains and engine hits
        threat_score = 0
        for u in url_details_list:
            if u.virustotal_malicious_count and u.virustotal_malicious_count > 0:
                threat_score += 40
            if u.domain_age_days is not None and u.domain_age_days < 30:
                threat_score += 35
                
        threat_score = min(100, threat_score)
        
        report = ThreatIntelReport(
            status=agg_status,
            providers=provider_details,
            urls=url_details_list
        )
        
        return report, threat_score

    def analyze_urls(self, urls: List[str], file_hash: Optional[str] = None) -> ThreatIntelReport:
        """Synchronous wrapper for interface compatibility.
        
        Spawns async loop runner to query providers.
        """
        # Run inside event loop context
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
        if loop.is_running():
            import threading
            report = None
            exception = None

            def worker():
                nonlocal report, exception
                new_loop = asyncio.new_event_loop()
                asyncio.set_event_loop(new_loop)
                try:
                    report, _ = new_loop.run_until_complete(
                        self.analyze_urls_async(urls, file_hash=file_hash)
                    )
                except Exception as e:
                    exception = e
                finally:
                    new_loop.close()

            thread = threading.Thread(target=worker)
            thread.start()
            thread.join()

            if exception:
                raise exception
            return report
        else:
            report, _ = loop.run_until_complete(self.analyze_urls_async(urls, file_hash=file_hash))
            return report

    async def _run_provider_safe(
        self,
        provider: ThreatProviderInterface,
        urls: List[str],
        file_hash: Optional[str] = None
    ) -> Tuple[str, Dict[str, Any], str]:
        name = provider.get_provider_name()
        try:
            if name == "virustotal":
                res = await provider.analyze_urls(urls, file_hash=file_hash)
            else:
                res = await provider.analyze_urls(urls)
                
            # Check if all URL responses are skipped
            if all(v.get("status") == "skipped" for v in res.values()):
                return name, {}, "skipped"
            return name, res, "completed"
        except Exception as e:
            logger.error(f"Threat provider {name} aggregate query failed: {str(e)}")
            return name, {}, "failed"
