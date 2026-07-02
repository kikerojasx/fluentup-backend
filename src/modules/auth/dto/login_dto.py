from pydantic import BaseModel, EmailStr


class LoginRequestDto(BaseModel):
    email: EmailStr
    password: str


class LoginResponseDto(BaseModel):
    user_id: str
    email: EmailStr
    access_token: str
