import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.logging import setup_logging, get_logger
from app.core.exceptions import AppException
from app.core.error_codes import ErrorCode
from app.api.router import api_v1_router, compatibility_router
from app.middleware.request_id import RequestIdMiddleware, get_current_request_id
from app.middleware.request_logging import RequestLoggingMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware

logger = get_logger("app.main")

# Initialize structured logging settings
setup_logging()

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifetime event lifecycle manager."""
    logger.info("Initializing Cyber Scam API Backend Foundation Startup checks...")
    
    # Verify/create temporary workspace folder
    os.makedirs(settings.TEMP_UPLOAD_DIR, exist_ok=True)
    logger.info(f"Temporary file directory verified at: '{settings.TEMP_UPLOAD_DIR}'")

    # Ensure all DB tables exist (creates new tables in SQLite dev; no-op when Alembic manages schema)
    try:
        from app.db.session import engine
        from app.db.base import Base
        import app.db.models  # noqa: F401 — ensure all model classes are registered in metadata
        Base.metadata.create_all(bind=engine, checkfirst=True)
        logger.info("Database schema verification complete.")
    except Exception as e:
        logger.warning(f"Database schema creation skipped or failed: {e}")
    
    yield
    
    logger.info("Initiating server shutdown procedures...")

app = FastAPI(
    title=settings.APP_NAME,
    description="Backend Foundation API supporting scam image and message analysis pipelines.",
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc"
)

# 1. Register Request ID Middleware (Must be executed first to track IDs in CORS/logging)
app.add_middleware(RequestIdMiddleware)

# 2. Register Request Latency Logging Middleware
app.add_middleware(RequestLoggingMiddleware)

# 3. Register Security Protection Headers Middleware
app.add_middleware(SecurityHeadersMiddleware)

# 4. CORS settings configuration
# Explicit allowed origins list from configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["*"],
)

# Deprecation alert warning middleware for direct compatibility alias mounts
@app.middleware("http")
async def add_deprecation_header(request: Request, call_next) -> Response:
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/api/") and not path.startswith("/api/v1/"):
        response.headers["Warning"] = "299 - Deprecated API Prefix. Migrate client calls to /api/v1"
    return response

# Centralized Exception Handler for Application Errors
@app.exception_handler(AppException)
async def app_exception_handler(request: Request, exc: AppException) -> JSONResponse:
    request_id = getattr(request.state, "request_id", get_current_request_id())
    
    logger.warning(
        f"AppException raised: {exc.code.value} - {exc.message}",
        extra={"request_id": request_id}
    )
    
    headers = {}
    if exc.status_code == 429 and isinstance(exc.details, dict) and "retry_after" in exc.details:
        headers["Retry-After"] = str(exc.details["retry_after"])
        
    return JSONResponse(
        status_code=exc.status_code,
        headers=headers,
        content={
            "error": {
                "code": exc.code.value,
                "message": exc.message,
                "request_id": request_id,
                "details": exc.details
            }
        }
    )

# Centralized Exception Handler for Request Validation Errors (FastAPI/Pydantic)
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    request_id = getattr(request.state, "request_id", get_current_request_id())
    
    # Parse validation errors into a clean dictionary list
    errors_summary = []
    for err in exc.errors():
        loc = " -> ".join(str(x) for x in err.get("loc", []))
        errors_summary.append({
            "field": loc,
            "issue": err.get("msg", "Value validation failed"),
            "type": err.get("type", "value_error")
        })
        
    logger.warning(
        f"Validation failed for request. Errors: {errors_summary}",
        extra={"request_id": request_id}
    )
    
    # Differentiate validation error codes for input type
    code = ErrorCode.VALIDATION_ERROR.value
    message = "Request validation failed."
    
    # Try to identify if type errors represent file or string constraints
    for err in errors_summary:
        if "input_type" in err["field"]:
            code = ErrorCode.INVALID_INPUT_TYPE.value
            message = "The input_type property is invalid or missing."
            break
        elif "content" in err["field"] or "body" in err["field"]:
            issue_lower = err["issue"].lower()
            if "too_short" in err["type"] or "less_than" in err["type"] or "must be at least" in issue_lower:
                code = ErrorCode.CONTENT_TOO_SHORT.value
                message = "The submitted text content is too short."
            elif "too_long" in err["type"] or "greater_than" in err["type"] or "cannot exceed" in issue_lower:
                code = ErrorCode.CONTENT_TOO_LARGE.value
                message = "The submitted text content exceeds maximum size constraints."
            elif "whitespace" in issue_lower:
                code = ErrorCode.EMPTY_CONTENT.value
                message = "Submitted text cannot consist of whitespace only."
            break

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id,
                "details": errors_summary
            }
        }
    )

# Fallback exception handler for unhandled internal exceptions (HTTP 500)
@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", get_current_request_id())
    
    # Log raw stack trace to logger safely
    logger.error(
        f"Unhandled Internal Server Exception: {str(exc)}",
        exc_info=True,
        extra={"request_id": request_id}
    )
    
    # Return generic safe output preventing file structure exposure
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "code": ErrorCode.INTERNAL_ERROR.value,
                "message": "An unexpected internal server error occurred.",
                "request_id": request_id,
                "details": None
            }
        }
    )

# Register routers
# 1. Version 1 canonical prefix endpoints
app.include_router(api_v1_router, prefix=settings.API_V1_PREFIX)

# 2. Compatibility alias prefix endpoints (delegates directly to same handlers)
app.include_router(compatibility_router, prefix="/api")
