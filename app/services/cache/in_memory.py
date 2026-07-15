import time
import threading
from typing import Dict, Tuple, Optional, Any
from app.services.interfaces.cache import CacheInterface

class InMemoryCache(CacheInterface):
    """Thread-safe, in-memory implementation of the application-wide CacheInterface."""
    
    def __init__(self):
        self._lock = threading.Lock()
        self._store: Dict[str, Tuple[float, Any]] = {}

    def get(self, key: str) -> Optional[Any]:
        now = time.time()
        with self._lock:
            if key in self._store:
                expire_at, value = self._store[key]
                if now < expire_at:
                    return value
                # Evict expired entry
                self._store.pop(key, None)
            return None

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        now = time.time()
        with self._lock:
            self._store[key] = (now + ttl_seconds, value)

    def clear(self) -> None:
        """Helper to clear cache entries (useful for test resets)."""
        with self._lock:
            self._store.clear()

# Global singleton instance of application cache
app_cache = InMemoryCache()
