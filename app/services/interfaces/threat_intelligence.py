import abc
from typing import List, Tuple, Optional
from app.schemas.analysis import ThreatIntelReport

class ThreatIntelligenceServiceInterface(abc.ABC):
    """Abstract interface defining future external domain reputation (VirusTotal/WHOIS) queries."""
    
    @abc.abstractmethod
    def analyze_urls(self, urls: List[str], file_hash: Optional[str] = None) -> ThreatIntelReport:
        """Queries VirusTotal and WHOIS lists for matched url domains.
        Returns:
            ThreatIntelReport object containing status, providers details, and url flags
        """
        pass
