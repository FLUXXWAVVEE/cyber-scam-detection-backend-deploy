import time
import logging
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from app.core.logging import get_logger

logger = get_logger("app.middleware.request_logging")

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Measures execution latency and logs structured JSON metadata for every API route call."""
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        start_time = time.perf_counter()
        
        # Extract metadata
        method = request.method
        path = request.url.path
        client_host = request.client.host if request.client else "unknown"
        
        # Try to retrieve generated request_id
        request_id = getattr(request.state, "request_id", "unknown")
        
        try:
            response = await call_next(request)
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            
            # Structured logging
            logger.info(
                f"HTTP {method} {path} processed in {duration_ms}ms with status {response.status_code}",
                extra={
                    "extra_info": {
                        "method": method,
                        "path": path,
                        "client_host": client_host,
                        "status_code": response.status_code,
                        "duration_ms": duration_ms,
                        "event": "request_completed"
                    }
                }
            )
            return response
            
        except Exception as e:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            logger.error(
                f"HTTP {method} {path} failed in {duration_ms}ms with exception: {str(e)}",
                exc_info=True,
                extra={
                    "extra_info": {
                        "method": method,
                        "path": path,
                        "client_host": client_host,
                        "status_code": 500,
                        "duration_ms": duration_ms,
                        "event": "request_failed"
                    }
                }
            )
            # Re-raise to allow custom centralized exception handlers to format JSON responses
            raise e
