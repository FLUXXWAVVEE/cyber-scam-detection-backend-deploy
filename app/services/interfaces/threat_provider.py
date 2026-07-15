import abc
from typing import List, Dict, Any, Optional

class ThreatProviderInterface(abc.ABC):
    """Abstract interface defining threat intelligence reputation query providers."""
    
    @abc.abstractmethod
    def get_provider_name(self) -> str:
        """Returns the unique name identifier of the provider (e.g., 'virustotal')."""
        pass
        
    @abc.abstractmethod
    async def analyze_urls(self, urls: List[str], file_hash: Optional[str] = None) -> Dict[str, Any]:
        """Queries target url metrics from the provider.
        
        Args:
            urls: A list of extracted url strings to scan.
            file_hash: An optional SHA256 file hash to scan.
            
        Returns:
            Dict mapping URLs to detailed provider scan metrics.
        """
        pass
