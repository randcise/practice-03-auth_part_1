from pydantic import BaseModel, EmailStr, field_validator
from typing import Optional
import re


class RegisterSchema(BaseModel):
    email: EmailStr
    password: str
    role: str = "reader"

    @field_validator("password")
    def validate_password(cls, value):

        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$"

        if not re.match(pattern, value):
            raise ValueError(
                "Password must contain uppercase, lowercase and digit"
            )

        return value


class LoginSchema(BaseModel):
    email: EmailStr
    password: str


class RefreshSchema(BaseModel):
    refresh_token: str


class UpdateProfileSchema(BaseModel):
    bio: Optional[str] = None


class ChangePasswordSchema(BaseModel):
    old_password: str
    new_password: str


class UserResponse(BaseModel):
    id: int
    email: str
    role: str
    bio: Optional[str]

    class Config:
        from_attributes = True
