import abc
from typing import Optional, Any

class CacheInterface(abc.ABC):
    """Abstract interface defining the application-wide shared caching service."""
    
    @abc.abstractmethod
    def get(self, key: str) -> Optional[Any]:
        """Retrieves a value from the cache by key. Returns None if expired or missing."""
        pass

    @abc.abstractmethod
    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        """Stores a value in the cache with a specific Time-To-Live."""
        pass
