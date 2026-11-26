from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=4, max_length=128)


class UserProfile(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    permissions: dict[str, Any] = {}
    is_active: bool
    last_login_at: Optional[datetime] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserProfile


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=191)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role_name: str = Field(pattern="^(admin|analyst|viewer)$")


class UserRoleUpdateRequest(BaseModel):
    role_name: Optional[str] = Field(default=None, pattern="^(admin|analyst|viewer)$")
    is_active: Optional[bool] = None
