"""Integration tests: versioned routers, configured CORS, health continuity."""

import httpx
import pytest
import respx

from src.common.constants import EnglishLevel, ProfessionalRole
from src.config.settings import get_settings
from src.main import app
from src.modules.users.controllers.users_controller import get_users_service
from src.modules.users.types.users_types import CreateUserProfileRequest, UserProfile

JWKS_URL = get_settings().jwks_url

PROFILE_PAYLOAD = {
    "email": "stub@example.com",
    "name": None,
    "level": EnglishLevel.B2.value,
    "role": ProfessionalRole.DEVELOPER.value,
    "interests": [],
    "preferred_study_time": None,
}


class _StubUsersService:
    async def get_profile(self, user_id: str) -> UserProfile:
        return UserProfile(id=user_id, **PROFILE_PAYLOAD)

    async def create_profile(self, request: CreateUserProfileRequest) -> UserProfile:
        return UserProfile(id="user-123", **request.model_dump())


async def test_api_v1_auth_me(client, auth_header, jwks_factory) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_factory()))
        response = await client.get("/api/v1/auth/me", headers=auth_header())
    assert response.status_code == 200
    assert response.json()["sub"] == "user-123"


async def test_api_v1_users_me_get_post(client, auth_header, jwks_factory) -> None:
    app.dependency_overrides[get_users_service] = lambda: _StubUsersService()
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(JWKS_URL).mock(
                return_value=httpx.Response(200, json=jwks_factory())
            )
            get_response = await client.get("/api/v1/users/me", headers=auth_header())
            post_response = await client.post(
                "/api/v1/users/me", json=PROFILE_PAYLOAD, headers=auth_header()
            )
    finally:
        app.dependency_overrides.pop(get_users_service, None)
    assert get_response.status_code == 200
    assert get_response.json()["id"] == "user-123"
    assert post_response.status_code == 200
    assert post_response.json()["email"] == PROFILE_PAYLOAD["email"]


async def test_users_me_no_profile_404(client, auth_header, jwks_factory) -> None:
    # Real dependency: DummyUsersRepository.get_by_id returns None.
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_factory()))
        response = await client.get("/api/v1/users/me", headers=auth_header())
    assert response.status_code == 404
    assert response.json()["detail"] == "Perfil no encontrado"


async def test_cors_preflight_allowed_origin(client) -> None:
    response = await client.options(
        "/api/v1/auth/me",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"


async def test_health_still_ok(client) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
