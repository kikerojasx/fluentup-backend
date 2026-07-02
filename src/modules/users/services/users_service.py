from fastapi import HTTPException, status

from src.modules.users.repositories.users_repository import UsersRepository
from src.modules.users.types.users_types import UserProfile, CreateUserProfileRequest


class UsersService:
    def __init__(self, repository: UsersRepository) -> None:
        self._repository = repository

    async def get_profile(self, user_id: str) -> UserProfile:
        profile = await self._repository.get_by_id(user_id)
        if not profile:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Perfil no encontrado",
            )
        return profile

    async def create_profile(self, request: CreateUserProfileRequest) -> UserProfile:
        return await self._repository.create(request)

    async def update_profile(self, user_id: str, request: CreateUserProfileRequest) -> UserProfile:
        return await self._repository.update(user_id, request)
