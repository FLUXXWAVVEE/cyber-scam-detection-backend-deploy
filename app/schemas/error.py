from typing import Any, Optional
from pydantic import BaseModel, Field

class ErrorDetail(BaseModel):
    code: str = Field(description="Machine-readable error code constant")
    message: str = Field(description="User-friendly error explanation message")
    request_id: str = Field(description="Request tracing ID matching X-Request-ID")
    details: Optional[Any] = Field(default=None, description="Optional extra validation/error parameters")

class ErrorResponse(BaseModel):
    error: ErrorDetail
