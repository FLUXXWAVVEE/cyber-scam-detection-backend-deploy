from typing import Any, Optional
from app.core.error_codes import ErrorCode

class AppException(Exception):
    """Base application exception for centralized JSON formatting"""
    def __init__(
        self,
        code: ErrorCode,
        message: str,
        status_code: int = 400,
        details: Optional[Any] = None
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details

class InvalidInputException(AppException):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.INVALID_REQUEST, details: Optional[Any] = None):
        super().__init__(code=code, message=message, status_code=400, details=details)

class FileValidationError(AppException):
    def __init__(self, message: str, code: ErrorCode, status_code: int = 400):
        super().__init__(code=code, message=message, status_code=status_code)

class ResourceNotFoundException(AppException):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.ANALYSIS_NOT_FOUND):
        super().__init__(code=code, message=message, status_code=404)

class ServiceNotImplementedException(AppException):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.SERVICE_NOT_IMPLEMENTED):
        super().__init__(code=code, message=message, status_code=501)

class PersistenceNotImplementedException(AppException):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.PERSISTENCE_NOT_IMPLEMENTED):
        super().__init__(code=code, message=message, status_code=501)

class AuthNotImplementedException(AppException):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.AUTH_NOT_IMPLEMENTED):
        super().__init__(code=code, message=message, status_code=501)

class AdminNotImplementedException(AppException):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.ADMIN_NOT_IMPLEMENTED):
        super().__init__(code=code, message=message, status_code=501)

class DatabaseOperationFailed(AppException):
    def __init__(self, message: str, details: Optional[Any] = None):
        super().__init__(
            code=ErrorCode.DATABASE_OPERATION_FAILED,
            message=message,
            status_code=500,
            details=details
        )

