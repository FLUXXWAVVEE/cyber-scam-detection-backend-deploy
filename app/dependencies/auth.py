import uuid
from typing import Optional
from fastapi import Request, Depends

from app.core.exceptions import AppException
from app.core.error_codes import ErrorCode
from app.dependencies.services import get_user_repository
from app.repositories.sqlalchemy import SQLAlchemyUserRepository
from app.db.models.user import User
from app.services.auth import decode_access_token

def get_optional_current_user(
    request: Request,
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository)
) -> Optional[User]:
    """Resolves user identity if Authorization Bearer header exists.
    
    If header is absent, returns None.
    If header is invalid/expired/malformed, raises HTTP 401 AppException.
    """
    auth_header = request.headers.get("authorization")
    if not auth_header:
        return None
        
    parts = auth_header.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_ACCESS_TOKEN,
            message="Malformed Authorization header. Must follow 'Bearer <token>'."
        )
        
    token = parts[1]
    payload = decode_access_token(token)
    
    user_id_str = payload.get("sub")
    if not user_id_str:
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_ACCESS_TOKEN,
            message="Access token payload is missing subject claim."
        )
        
    try:
        user_uuid = uuid.UUID(user_id_str)
    except ValueError:
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_ACCESS_TOKEN,
            message="Invalid user ID format in access token subject claim."
        )
        
    user = user_repo.get_by_id(user_uuid)
    if not user:
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_ACCESS_TOKEN,
            message="Authenticated user account does not exist."
        )
        
    if not user.is_active:
        raise AppException(
            status_code=403,
            code=ErrorCode.ACCOUNT_DISABLED,
            message="This user account has been disabled."
        )
        
    return user

def require_authenticated_user(
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> User:
    """Requires an authenticated identity, raising a 401 error if absent."""
    if not current_user:
        raise AppException(
            status_code=401,
            code=ErrorCode.AUTHENTICATION_REQUIRED,
            message="Authentication is required to access this resource."
        )
    return current_user

def require_admin(
    current_user: User = Depends(require_authenticated_user)
) -> User:
    """Enforces admin role validation, raising a 403 error if not admin."""
    if current_user.role != "admin":
        raise AppException(
            status_code=403,
            code=ErrorCode.ADMIN_REQUIRED,
            message="Administrator privileges are required to access this resource."
        )
    return current_user
