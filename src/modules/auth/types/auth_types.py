from pydantic import BaseModel

from src.common.constants import EnglishLevel, ProfessionalRole, Interest


class AuthUser(BaseModel):
    id: str
    email: str
    name: str | None
    level: EnglishLevel
    role: ProfessionalRole
    interests: list[Interest]
    preferred_study_time: str | None


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginResponse(BaseModel):
    user: AuthUser
    access_token: str


class RegisterRequest(BaseModel):
    email: str
    password: str


class RegisterResponse(BaseModel):
    user: AuthUser
    access_token: str
