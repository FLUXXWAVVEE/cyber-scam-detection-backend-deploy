import os
from typing import List
from app.core.config import settings
from app.core.error_codes import ErrorCode
from app.core.exceptions import FileValidationError

def validate_magic_bytes(content: bytes) -> str:
    """Verifies files signatures against supported image magic bytes.
    Returns: The matched mime-type or raises FileValidationError.
    """
    if len(content) == 0:
        raise FileValidationError(
            "Uploaded file is empty (0 bytes).",
            ErrorCode.EMPTY_FILE,
            status_code=400
        )

    # Magic Bytes signatures
    # PNG: 89 50 4E 47 0D 0A 1A 0A
    # JPEG: FF D8 FF
    # WebP: RIFF (first 4 bytes) and WEBP (offset 8-11)

    # 1. Check PNG signature
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
        
    # 2. Check JPEG signature
    if content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
        
    # 3. Check WebP signature
    if len(content) >= 12 and content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        return "image/webp"
        
    raise FileValidationError(
        "Uploaded file content signature (magic bytes) does not match supported image formats (PNG, JPEG, WebP).",
        ErrorCode.INVALID_FILE_CONTENT,
        status_code=415
    )

def validate_image_upload(file_size: int, content_type: str) -> None:
    """Performs synchronous header validations on MIME types and file limits."""
    # Check mime list
    if content_type not in settings.ALLOWED_IMAGE_MIME_TYPES:
        raise FileValidationError(
            f"Unsupported file format: '{content_type}'. Allowed types: PNG, JPEG, WebP.",
            ErrorCode.UNSUPPORTED_FILE_TYPE,
            status_code=415
        )
        
    # Check size bounds
    if file_size > settings.MAX_UPLOAD_SIZE_BYTES:
        max_mb = settings.MAX_UPLOAD_SIZE_BYTES / (1024 * 1024)
        raise FileValidationError(
            f"File is too large ({file_size / (1024 * 1024):.2f} MB). Maximum size is {max_mb:.0f} MB.",
            ErrorCode.FILE_TOO_LARGE,
            status_code=413
        )
