import hashlib
import secrets
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import APIRouter, Depends, Request, Response, status

from app.schemas.auth import RegisterRequest, LoginRequest, TokenResponse, UserResponse
from app.core.exceptions import AppException
from app.core.error_codes import ErrorCode
from app.core.config import settings
from app.dependencies.services import get_user_repository, get_session_repository
from app.dependencies.auth import require_authenticated_user, get_optional_current_user
from app.repositories.sqlalchemy import SQLAlchemyUserRepository, SQLAlchemySessionRepository
from app.services.auth import hash_password, verify_password, create_access_token
from app.utils.rate_limit import check_rate_limit, get_client_ip, hash_email
from app.db.models.user import User

router = APIRouter()
logger = logging.getLogger("app.api.v1.auth")

def get_cookie_params(request: Request) -> dict:
    """Helper to dynamically configure samesite/secure cookie policies based on request scheme."""
    is_secure = (request.url.scheme == "https") or (request.headers.get("x-forwarded-proto") == "https")
    if is_secure:
        return {"samesite": "none", "secure": True}
    return {"samesite": "lax", "secure": False}

def validate_csrf(request: Request) -> None:
    """Performs Origin/Referer verification for cookie-authenticated endpoints."""
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    
    # Check origin
    if origin:
        if origin not in settings.ALLOWED_ORIGINS:
            logger.warning(f"CSRF Alert: Request Origin {origin} not in ALLOWED_ORIGINS.")
            raise AppException(
                status_code=403,
                code=ErrorCode.FORBIDDEN,
                message="CORS Origin validation failed. Access denied."
            )
        return

    # Fallback to referer check
    if referer:
        matched = False
        for allowed in settings.ALLOWED_ORIGINS:
            if referer.startswith(allowed):
                matched = True
                break
        if not matched:
            logger.warning(f"CSRF Alert: Request Referer {referer} not matched to ALLOWED_ORIGINS.")
            raise AppException(
                status_code=403,
                code=ErrorCode.FORBIDDEN,
                message="CORS Referer validation failed. Access denied."
            )

@router.post(
    "/auth/register",
    summary="Register User",
    status_code=status.HTTP_201_CREATED,
    response_model=UserResponse,
    tags=["Authentication"]
)
def register_user(
    request: Request,
    payload: RegisterRequest,
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository)
) -> UserResponse:
    """Registers a new user account with unique email enforcement."""
    client_ip = get_client_ip(request)
    email_hash = hash_email(payload.email)
    
    # Throttling limits: 3 requests per 1 minute per IP / target email
    check_rate_limit(f"register_ip:{client_ip}", max_requests=3)
    check_rate_limit(f"register_email:{email_hash}", max_requests=3)

    # Check email uniqueness
    existing_user = user_repo.get_by_email(payload.email)
    if existing_user:
        raise AppException(
            status_code=409,
            code=ErrorCode.EMAIL_ALREADY_REGISTERED,
            message="An account with this email address is already registered."
        )

    # Hash password using Argon2id
    pass_hash = hash_password(payload.password)
    
    # Create user
    user = user_repo.create(
        email=payload.email,
        password_hash=pass_hash,
        full_name=payload.name
    )
    
    logger.info(f"Registered new user account: {user.id}")
    return user

@router.post(
    "/auth/login",
    summary="Login Session",
    tags=["Authentication"]
)
def login_user(
    request: Request,
    response: Response,
    payload: LoginRequest,
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository),
    session_repo: SQLAlchemySessionRepository = Depends(get_session_repository)
) -> dict:
    """Authenticates credentials, generates JWT access tokens, and sets HttpOnly refresh cookies."""
    client_ip = get_client_ip(request)
    email_hash = hash_email(payload.email)
    
    # Throttling limits: 5 requests per 1 minute
    check_rate_limit(f"login:{email_hash}:{client_ip}", max_requests=5)

    user = user_repo.get_by_email(payload.email)
    if not user or not user.password_hash:
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_CREDENTIALS,
            message="Invalid email address or password."
        )

    # Verify Argon2id password hash
    if not verify_password(user.password_hash, payload.password):
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_CREDENTIALS,
            message="Invalid email address or password."
        )

    # Account status check
    if not user.is_active:
        raise AppException(
            status_code=403,
            code=ErrorCode.ACCOUNT_DISABLED,
            message="This user account has been disabled."
        )

    # Create session
    refresh_token = secrets.token_urlsafe(32)
    refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    
    ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()
    user_agent = request.headers.get("user-agent")

    session_repo.create_session(
        user_id=user.id,
        token_hash=refresh_hash,
        expires_at=expires_at,
        ip_hash=ip_hash,
        user_agent=user_agent
    )

    # Update last_login_at
    user.last_login_at = datetime.now(timezone.utc)
    user_repo.update(user)

    # Generate short-lived JWT access token
    access_token = create_access_token(str(user.id))

    # Set secure HttpOnly refresh cookie
    cookie_params = get_cookie_params(request)
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        samesite=cookie_params["samesite"],
        secure=cookie_params["secure"],
        path="/api/v1/auth",  # Restrict path transmission
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
    )

    logger.info(f"User login successful: {user.id}")
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_active": user.is_active,
            "is_verified": user.is_verified,
            "created_at": user.created_at,
            "last_login_at": user.last_login_at
        }
    }

@router.post(
    "/auth/refresh",
    summary="Refresh Session",
    tags=["Authentication"]
)
def refresh_session(
    request: Request,
    response: Response,
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository),
    session_repo: SQLAlchemySessionRepository = Depends(get_session_repository)
) -> dict:
    """Rotates session tokens atomically using the HttpOnly cookie."""
    client_ip = get_client_ip(request)
    check_rate_limit(f"refresh:{client_ip}", max_requests=10)

    # CSRF check
    validate_csrf(request)

    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise AppException(
            status_code=401,
            code=ErrorCode.AUTHENTICATION_REQUIRED,
            message="Session refresh token is missing."
        )

    # Query active session
    refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
    session = session_repo.get_active_session_by_hash(refresh_hash)
    if not session:
        # Invalidated or revoked session
        raise AppException(
            status_code=401,
            code=ErrorCode.SESSION_EXPIRED,
            message="Active session was not found or has been revoked."
        )

    user = user_repo.get_by_id(session.user_id)
    if not user or not user.is_active:
        raise AppException(
            status_code=403,
            code=ErrorCode.ACCOUNT_DISABLED,
            message="Associated user account is inactive or disabled."
        )

    # Rotate Refresh Token
    new_refresh_token = secrets.token_urlsafe(32)
    new_refresh_hash = hashlib.sha256(new_refresh_token.encode("utf-8")).hexdigest()
    
    current_time = datetime.now(timezone.utc)
    session.token_hash = new_refresh_hash
    session.expires_at = current_time + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    session.last_used_at = current_time
    session_repo.update_session(session)

    # Generate new access token
    access_token = create_access_token(str(user.id))

    # Set replacement refresh cookie
    cookie_params = get_cookie_params(request)
    response.set_cookie(
        key="refresh_token",
        value=new_refresh_token,
        httponly=True,
        samesite=cookie_params["samesite"],
        secure=cookie_params["secure"],
        path="/api/v1/auth",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_active": user.is_active,
            "is_verified": user.is_verified,
            "created_at": user.created_at,
            "last_login_at": user.last_login_at
        }
    }

@router.post(
    "/auth/logout",
    summary="Logout Session",
    tags=["Authentication"]
)
def logout_user(
    request: Request,
    response: Response,
    session_repo: SQLAlchemySessionRepository = Depends(get_session_repository)
) -> dict:
    """Revokes the current session and clears the browser refresh token cookie."""
    # CSRF check
    validate_csrf(request)

    refresh_token = request.cookies.get("refresh_token")
    if refresh_token:
        refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        session_repo.revoke_session(refresh_hash)

    # Clear cookie
    cookie_params = get_cookie_params(request)
    response.delete_cookie(
        key="refresh_token",
        path="/api/v1/auth",
        samesite=cookie_params["samesite"],
        secure=cookie_params["secure"]
    )
    return {"status": "success"}

@router.post(
    "/auth/logout-all",
    summary="Logout All Devices",
    tags=["Authentication"]
)
def logout_all_devices(
    request: Request,
    response: Response,
    current_user: User = Depends(require_authenticated_user),
    session_repo: SQLAlchemySessionRepository = Depends(get_session_repository)
) -> dict:
    """Invalidates all sessions database records for the logged-in user."""
    # CSRF check
    validate_csrf(request)

    session_repo.revoke_all_user_sessions(current_user.id)
    
    # Clear current cookie
    cookie_params = get_cookie_params(request)
    response.delete_cookie(
        key="refresh_token",
        path="/api/v1/auth",
        samesite=cookie_params["samesite"],
        secure=cookie_params["secure"]
    )
    return {"status": "success"}

@router.get(
    "/auth/me",
    summary="Get current logged in user details",
    response_model=UserResponse,
    tags=["Authentication"]
)
def get_me(
    current_user: User = Depends(require_authenticated_user)
) -> UserResponse:
    """Resolves session access token and returns sanitized user parameters."""
    return current_user
