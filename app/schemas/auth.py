from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import datetime

class RegisterRequest(BaseModel):
    name: str = Field(description="User display name")
    email: EmailStr = Field(description="Email address")
    password: str = Field(min_length=8, description="User password (min 8 chars)")

class LoginRequest(BaseModel):
    email: EmailStr = Field(description="Email address")
    password: str = Field(description="Account password")

class TokenResponse(BaseModel):
    access_token: str
    token_type: str

import uuid

class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    full_name: Optional[str] = None
    role: str
    is_active: bool
    is_verified: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None

    class Config:
        from_attributes = True

class PasswordChangeRequest(BaseModel):
    current_password: str = Field(description="Existing password")
    new_password: str = Field(min_length=8, description="New password (min 8 chars)")

class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(None, description="Updated display name")
