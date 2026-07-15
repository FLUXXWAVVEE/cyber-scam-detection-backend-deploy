import jwt
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import settings
from app.core.exceptions import AppException
from app.core.error_codes import ErrorCode

logger = logging.getLogger("app.services.auth")
ph = PasswordHasher()

def hash_password(password: str) -> str:
    """Hashes a password using Argon2id."""
    return ph.hash(password)

def verify_password(hash_str: str, password: str) -> bool:
    """Verifies a password against an Argon2id hash."""
    try:
        return ph.verify(hash_str, password)
    except VerifyMismatchError:
        return False
    except Exception as e:
        logger.error(f"Argon2 verification failed: {str(e)}")
        return False

def create_access_token(user_id: str, expires_delta: Optional[timedelta] = None) -> str:
    """Generates a short-lived access JWT token."""
    to_encode = {
        "sub": user_id,
        "type": "access",
        "jti": str(uuid.uuid4())
    }
    
    current_time = datetime.now(timezone.utc)
    if expires_delta:
        expire = current_time + expires_delta
    else:
        expire = current_time + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        
    to_encode.update({
        "exp": int(expire.timestamp()),
        "iat": int(current_time.timestamp())
    })
    
    return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

def decode_access_token(token: str) -> Dict[str, Any]:
    """Decodes and validates an access JWT token."""
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        if payload.get("type") != "access":
            raise AppException(
                status_code=401,
                code=ErrorCode.INVALID_ACCESS_TOKEN,
                message="Invalid token type."
            )
        return payload
    except jwt.ExpiredSignatureError:
        raise AppException(
            status_code=401,
            code=ErrorCode.ACCESS_TOKEN_EXPIRED,
            message="The access token has expired."
        )
    except jwt.InvalidTokenError:
        raise AppException(
            status_code=401,
            code=ErrorCode.INVALID_ACCESS_TOKEN,
            message="The access token is invalid."
        )
