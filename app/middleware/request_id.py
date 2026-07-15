import contextvars
import uuid
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

# Global ContextVar to store Request ID for thread/coroutine logging access
request_id_var = contextvars.ContextVar("request_id", default="")

class RequestIdMiddleware(BaseHTTPMiddleware):
    """Injects and tracks a unique UUID Request ID for every incoming execution flow."""
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Check if client passed a request ID header, otherwise generate a UUID
        request_id = request.headers.get("X-Request-ID")
        if not request_id:
            request_id = str(uuid.uuid4())
            
        # Store in Request State
        request.state.request_id = request_id
        
        # Set context variables
        token = request_id_var.set(request_id)
        
        try:
            response = await call_next(request)
        finally:
            # Always reset context variable after dispatch
            request_id_var.reset(token)
            
        # Attach request ID to response header
        response.headers["X-Request-ID"] = request_id
        return response

def get_current_request_id() -> str:
    """Returns the current request ID stored in ContextVar."""
    return request_id_var.get()
