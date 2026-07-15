from pydantic import BaseModel, EmailStr, Field

class UserResponse(BaseModel):
    name: str = Field(description="User display name")
    email: EmailStr = Field(description="Account email address")
    role: str = Field(description="Account role: user or admin")
