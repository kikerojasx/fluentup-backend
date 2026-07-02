from fastapi import HTTPException, status

from src.modules.auth.dto.login_dto import LoginRequestDto, LoginResponseDto
from src.modules.auth.dto.register_dto import RegisterRequestDto, RegisterResponseDto


class AuthService:
    async def login(self, dto: LoginRequestDto) -> LoginResponseDto:
        # Supabase Auth se maneja en el frontend; el backend valida token por JWKS.
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="El backend no implementa login directo; use Supabase Auth en el frontend.",
        )

    async def register(self, dto: RegisterRequestDto) -> RegisterResponseDto:
        # Supabase Auth se maneja en el frontend; el backend valida token por JWKS.
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="El backend no implementa registro directo; use Supabase Auth en el frontend.",
        )
