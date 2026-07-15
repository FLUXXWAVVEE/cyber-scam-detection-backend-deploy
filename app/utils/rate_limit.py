import hashlib
import time
import threading
import logging
from typing import Dict, List, Tuple, Optional
from fastapi import Request
from app.core.exceptions import AppException
from app.core.error_codes import ErrorCode
from app.core.config import settings

logger = logging.getLogger("app.utils.rate_limit")

class BoundedRateLimiter:
    """Thread-safe in-memory sliding window rate limiter with capacity constraints."""
    
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: Dict[str, List[float]] = {}
        self.max_keys = 10000

    def _cleanup_expired(self, current_time: float):
        """Evicts expired keys and trims timestamp entries.
        
        Assumes the thread lock is already acquired by the caller.
        """
        keys_to_delete = []
        for key, timestamps in self.requests.items():
            # Keep only timestamps within the last 60 seconds
            valid_timestamps = [t for t in timestamps if current_time - t <= 60.0]
            if not valid_timestamps:
                keys_to_delete.append(key)
            else:
                self.requests[key] = valid_timestamps
        
        for key in keys_to_delete:
            self.requests.pop(key, None)

    def is_rate_limited(self, key: str, max_requests: int, window_seconds: float = 60.0) -> Tuple[bool, int]:
        """Checks request frequency against limit rules.
        
        Returns:
            Tuple[bool, int]: (is_limited, retry_after_seconds)
        """
        with self.lock:
            current_time = time.monotonic()
            
            # Prevent memory leaks by cleaning cache if cap is reached
            if len(self.requests) >= self.max_keys:
                self._cleanup_expired(current_time)
                
            # Hard limit fallback if cache remains full
            if len(self.requests) >= self.max_keys and key not in self.requests:
                oldest_key = next(iter(self.requests.keys()))
                self.requests.pop(oldest_key, None)

            timestamps = self.requests.get(key, [])
            timestamps = [t for t in timestamps if current_time - t <= window_seconds]
            
            if len(timestamps) >= max_requests:
                oldest_ts = timestamps[0]
                retry_after = int(max(1.0, window_seconds - (current_time - oldest_ts)))
                return True, retry_after
            
            timestamps.append(current_time)
            self.requests[key] = timestamps
            return False, 0

    def clear(self):
        """Resets the rate limiter cache (useful for testing)."""
        with self.lock:
            self.requests.clear()

limiter = BoundedRateLimiter()

def get_client_ip(request: Request) -> str:
    """Extracts client IP. Respects trusted proxy lists if configured."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    
    x_forwarded_for = request.headers.get("x-forwarded-for")
    if x_forwarded_for and settings.TRUSTED_PROXIES:
        if client_ip in settings.TRUSTED_PROXIES:
            parts = [p.strip() for p in x_forwarded_for.split(",")]
            if parts:
                return parts[0]
                
    return client_ip

def hash_email(email: str) -> str:
    """Produces a deterministic SHA-256 hash of a normalized email address."""
    normalized = email.strip().lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

def check_rate_limit(key: str, max_requests: int, window_seconds: float = 60.0) -> None:
    """Enforces rate limiting. Raises a 429 AppException on violation."""
    is_limited, retry_after = limiter.is_rate_limited(key, max_requests, window_seconds)
    if is_limited:
        raise AppException(
            status_code=429,
            code=ErrorCode.RATE_LIMIT_EXCEEDED,
            message=f"Rate limit exceeded. Please try again after {retry_after} seconds.",
            details={"retry_after": retry_after}
        )
