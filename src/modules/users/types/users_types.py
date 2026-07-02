from pydantic import BaseModel

from src.common.constants import EnglishLevel, ProfessionalRole, Interest


class UserProfile(BaseModel):
    id: str
    email: str
    name: str | None
    level: EnglishLevel
    role: ProfessionalRole
    interests: list[Interest]
    preferred_study_time: str | None


class CreateUserProfileRequest(BaseModel):
    email: str
    name: str | None
    level: EnglishLevel
    role: ProfessionalRole
    interests: list[Interest]
    preferred_study_time: str | None
