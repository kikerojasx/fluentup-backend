"""Unit tests for JWT validation: RS256 signature, audience, JWKS cache, rotation."""

import asyncio
import time

import httpx
import jwt as pyjwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from src.common.security import jwt as jwt_module
from src.common.security.jwt import JWKS_UNAVAILABLE_DETAIL, get_current_user
from src.config.settings import get_settings

JWKS_URL = get_settings().jwks_url
INVALID_TOKEN_DETAIL = "Token inválido"


def _credentials(header: dict[str, str]) -> HTTPAuthorizationCredentials:
    return HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials=header["Authorization"].removeprefix("Bearer "),
    )


def _assert_401(exc_info: pytest.ExceptionInfo[HTTPException]) -> None:
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == INVALID_TOKEN_DETAIL
    assert exc_info.value.headers == {"WWW-Authenticate": "Bearer"}


def _assert_503(exc_info: pytest.ExceptionInfo[HTTPException]) -> None:
    assert exc_info.value.status_code == 503
    assert exc_info.value.detail == JWKS_UNAVAILABLE_DETAIL
    assert not (exc_info.value.headers or {}).get("WWW-Authenticate")


async def test_valid_token_returns_payload(auth_header, jwks_factory) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory())
        )
        payload = await get_current_user(_credentials(auth_header()))
    assert payload["sub"] == "user-123"
    assert payload["aud"] == "authenticated"
    assert route.call_count == 1


async def test_invalid_signature_401(auth_header, jwks_factory) -> None:
    foreign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    token = pyjwt.encode(
        {"sub": "user-123", "aud": "authenticated", "iat": now, "exp": now + 3600},
        foreign_key,
        algorithm="RS256",
        headers={"kid": "test-kid"},
    )
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_factory()))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(
                HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
            )
    _assert_401(exc_info)


async def test_expired_401(auth_header, jwks_factory) -> None:
    now = int(time.time())
    header = auth_header(extra_claims={"iat": now - 120, "exp": now - 60})
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_factory()))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(header))
    _assert_401(exc_info)


async def test_wrong_audience_401(auth_header, jwks_factory) -> None:
    header = auth_header(extra_claims={"aud": "not-the-configured-audience"})
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_factory()))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(header))
    _assert_401(exc_info)


async def test_jwks_unreachable_503(auth_header) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(side_effect=httpx.ConnectError("unreachable"))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(auth_header()))
    _assert_503(exc_info)


async def test_jwks_500_503(auth_header) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(500, json={"error": "boom"}))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(auth_header()))
    _assert_503(exc_info)


async def test_jwks_malformed_503(auth_header) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, text="<not-json"))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(auth_header()))
    _assert_503(exc_info)


async def test_jwks_empty_keys_503(auth_header) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json={"keys": []}))
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(auth_header()))
    _assert_503(exc_info)


async def test_fresh_cache_avoids_http(auth_header, jwks_factory) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory())
        )
        await get_current_user(_credentials(auth_header()))
        payload = await get_current_user(_credentials(auth_header()))
    assert payload["sub"] == "user-123"
    assert route.call_count == 1


async def test_expired_cache_refreshes(auth_header, jwks_factory, monkeypatch) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory())
        )
        await get_current_user(_credentials(auth_header()))
        # Age the cache beyond its TTL without sleeping.
        monkeypatch.setattr(
            jwt_module,
            "_jwks_fetched_at",
            jwt_module._jwks_fetched_at - jwt_module.JWKS_CACHE_TTL_SECONDS - 1,
        )
        payload = await get_current_user(_credentials(auth_header()))
    assert payload["sub"] == "user-123"
    assert route.call_count == 2


async def test_concurrent_requests_single_refetch(auth_header, jwks_factory) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory())
        )
        results = await asyncio.gather(
            *(get_current_user(_credentials(auth_header())) for _ in range(10))
        )
    assert all(payload["sub"] == "user-123" for payload in results)
    assert route.call_count == 1


async def test_unknown_kid_refetches_then_accepts(auth_header, jwks_factory) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            side_effect=[
                httpx.Response(200, json=jwks_factory(kid="rotated-out-kid")),
                httpx.Response(200, json=jwks_factory(kid="rotated-in-kid")),
            ]
        )
        payload = await get_current_user(_credentials(auth_header(kid="rotated-in-kid")))
    assert payload["sub"] == "user-123"
    assert route.call_count == 2


async def test_unknown_kid_refetches_then_rejects_401(auth_header, jwks_factory) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory(kid="some-other-kid"))
        )
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(auth_header(kid="ghost-kid")))
    _assert_401(exc_info)
    assert route.call_count == 2


async def test_stale_cache_served_when_refresh_fails(
    auth_header, jwks_factory, monkeypatch
) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            side_effect=[
                httpx.Response(200, json=jwks_factory()),
                httpx.ConnectError("unreachable"),
            ]
        )
        await get_current_user(_credentials(auth_header()))
        # Age the cache beyond its TTL so the next request must refresh.
        monkeypatch.setattr(
            jwt_module,
            "_jwks_fetched_at",
            jwt_module._jwks_fetched_at - jwt_module.JWKS_CACHE_TTL_SECONDS - 1,
        )
        payload = await get_current_user(_credentials(auth_header()))
    assert payload["sub"] == "user-123"
    assert route.call_count == 2


async def test_failure_negative_cache_avoids_refetch(auth_header) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(side_effect=httpx.ConnectError("unreachable"))
        with pytest.raises(HTTPException) as first_exc:
            await get_current_user(_credentials(auth_header()))
        # Within JWKS_FAILURE_RETRY_SECONDS the second request must not hit
        # the network again: it fails fast with the same 503.
        with pytest.raises(HTTPException) as second_exc:
            await get_current_user(_credentials(auth_header()))
    _assert_503(first_exc)
    _assert_503(second_exc)
    assert route.call_count == 1


async def test_unknown_kid_refetch_throttled(auth_header, jwks_factory) -> None:
    # Two unknown-kid requests inside the min interval cause exactly one
    # forced refetch on top of the initial fetch: call_count stays at 2.
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory(kid="some-other-kid"))
        )
        for _ in range(2):
            with pytest.raises(HTTPException) as exc_info:
                await get_current_user(_credentials(auth_header(kid="ghost-kid")))
            _assert_401(exc_info)
    assert route.call_count == 2


@pytest.mark.parametrize("keys", [["x"], [None]])
async def test_jwks_non_dict_key_elements_503(auth_header, keys) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json={"keys": keys})
        )
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(_credentials(auth_header()))
    _assert_503(exc_info)
    assert jwt_module._jwks_cache is None


async def test_kid_less_token_401_after_single_refetch(
    auth_header, jwks_factory, private_key
) -> None:
    now = int(time.time())
    token = pyjwt.encode(
        {"sub": "user-123", "aud": "authenticated", "iat": now, "exp": now + 3600},
        private_key,
        algorithm="RS256",
    )
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    with respx.mock(assert_all_called=False) as router:
        route = router.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json=jwks_factory())
        )
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(credentials)
    _assert_401(exc_info)
    assert route.call_count == 2
