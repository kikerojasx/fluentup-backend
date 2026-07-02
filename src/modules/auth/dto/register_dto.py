from pydantic import BaseModel, EmailStr


class RegisterRequestDto(BaseModel):
    email: EmailStr
    password: str


class RegisterResponseDto(BaseModel):
    user_id: str
    email: EmailStr
    access_token: str
