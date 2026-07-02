from fastapi import APIRouter, Depends

from src.common.security.jwt import get_current_user
from src.modules.users.types.users_types import UserProfile, CreateUserProfileRequest
from src.modules.users.services.users_service import UsersService

router = APIRouter()


async def get_users_service() -> UsersService:
    # TODO: inyectar repositorio real con SQLAlchemy
    from src.modules.users.repositories.users_repository import UsersRepository

    class DummyUsersRepository(UsersRepository):
        async def get_by_id(self, user_id: str) -> UserProfile | None:
            return None

        async def create(self, request: CreateUserProfileRequest) -> UserProfile:
            raise NotImplementedError()

        async def update(self, user_id: str, request: CreateUserProfileRequest) -> UserProfile:
            raise NotImplementedError()

    return UsersService(DummyUsersRepository())


@router.get("/me", response_model=UserProfile)
async def get_my_profile(
    user: dict = Depends(get_current_user),
    service: UsersService = Depends(get_users_service),
):
    return await service.get_profile(user["sub"])


@router.post("/me", response_model=UserProfile)
async def create_my_profile(
    request: CreateUserProfileRequest,
    user: dict = Depends(get_current_user),
    service: UsersService = Depends(get_users_service),
):
    return await service.create_profile(request)
