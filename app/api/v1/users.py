import logging
from fastapi import APIRouter, Depends, status

from app.schemas.auth import UserResponse, PasswordChangeRequest, ProfileUpdateRequest
from app.core.exceptions import AppException
from app.core.error_codes import ErrorCode
from app.dependencies.auth import require_authenticated_user
from app.dependencies.services import get_user_repository, get_session_repository
from app.repositories.sqlalchemy import SQLAlchemyUserRepository, SQLAlchemySessionRepository
from app.services.auth import hash_password, verify_password
from app.db.models.user import User

router = APIRouter()
logger = logging.getLogger("app.api.v1.users")

@router.get(
    "/users/me",
    summary="Get User Details",
    response_model=UserResponse,
    tags=["User Management"]
)
def get_user_profile(
    current_user: User = Depends(require_authenticated_user)
) -> UserResponse:
    """Returns the details of the currently logged-in user (delegates to require_authenticated_user)."""
    return current_user

@router.patch(
    "/users/me",
    summary="Update User Profile",
    response_model=UserResponse,
    tags=["User Management"]
)
def update_user_profile(
    payload: ProfileUpdateRequest,
    current_user: User = Depends(require_authenticated_user),
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository)
) -> UserResponse:
    """Updates mutable profile fields (such as full name) for the active user."""
    if payload.full_name is not None:
        current_user.full_name = payload.full_name
        
    updated_user = user_repo.update(current_user)
    logger.info(f"User profile updated: {updated_user.id}")
    return updated_user

@router.post(
    "/users/me/change-password",
    summary="Change User Password",
    tags=["User Management"]
)
def change_user_password(
    payload: PasswordChangeRequest,
    current_user: User = Depends(require_authenticated_user),
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository),
    session_repo: SQLAlchemySessionRepository = Depends(get_session_repository)
) -> dict:
    """Rotates user passwords securely, invalidating all current sessions on success."""
    # Verify current password
    if not current_user.password_hash or not verify_password(current_user.password_hash, payload.current_password):
        raise AppException(
            status_code=401,
            code=ErrorCode.CURRENT_PASSWORD_INCORRECT,
            message="The current password provided is incorrect."
        )

    # Prevent same password replacement
    if verify_password(current_user.password_hash, payload.new_password):
        raise AppException(
            status_code=400,
            code=ErrorCode.VALIDATION_ERROR,
            message="New password cannot be identical to the current password."
        )

    # Hash and save new password
    current_user.password_hash = hash_password(payload.new_password)
    user_repo.update(current_user)

    # Revoke all sessions to force re-authentication across all devices
    session_repo.revoke_all_user_sessions(current_user.id)
    
    logger.info(f"User password changed. Sessions revoked: {current_user.id}")
    
    return {
        "status": "success",
        "message": "Password changed successfully. All active sessions have been revoked. Please log in again."
    }

@router.delete(
    "/users/me",
    summary="Delete User Account",
    status_code=status.HTTP_200_OK,
    tags=["User Management"]
)
def delete_user_account(
    current_user: User = Depends(require_authenticated_user),
    user_repo: SQLAlchemyUserRepository = Depends(get_user_repository),
    session_repo: SQLAlchemySessionRepository = Depends(get_session_repository)
) -> dict:
    """Soft-deactivates the user's account and terminates all active sessions."""
    current_user.is_active = False
    user_repo.update(current_user)
    
    session_repo.revoke_all_user_sessions(current_user.id)
    
    logger.info(f"User soft-deleted / deactivated their account: {current_user.id}")
    return {"status": "success", "message": "Account deactivated and logged out successfully."}
