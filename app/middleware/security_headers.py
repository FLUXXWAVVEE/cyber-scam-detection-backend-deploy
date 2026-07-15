from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Appends security headers to API responses without breaking Swagger docs."""
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        
        # Prevent MIME type sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"
        
        # Frame protection (prevent clickjacking, allow Swagger UI inside docs)
        if not request.url.path.startswith("/docs") and not request.url.path.startswith("/redoc"):
            response.headers["X-Frame-Options"] = "DENY"
            
        # Basic referrer configurations
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        
        return response
