"""Supabase RS256 JWT validation with a TTL-bounded, single-flight JWKS cache."""

import asyncio
import time

import httpx
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from src.config.settings import get_settings

JWKS_CACHE_TTL_SECONDS: int = 900
JWKS_UNAVAILABLE_DETAIL: str = "Servicio de autenticación no disponible"
INVALID_TOKEN_DETAIL: str = "Token inválido"

security = HTTPBearer()

_jwks_cache: dict | None = None
_jwks_fetched_at: float = 0.0
_jwks_lock = asyncio.Lock()


def _reset_jwks_cache_for_testing() -> None:
    global _jwks_cache, _jwks_fetched_at
    _jwks_cache = None
    _jwks_fetched_at = 0.0


def _jwks_unavailable(exc: Exception) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=JWKS_UNAVAILABLE_DETAIL,
    )


def _invalid_token(exc: Exception | None = None) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=INVALID_TOKEN_DETAIL,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _cache_is_fresh() -> bool:
    return (
        _jwks_cache is not None
        and (time.monotonic() - _jwks_fetched_at) < JWKS_CACHE_TTL_SECONDS
    )


async def _fetch_jwks(force: bool = False) -> dict:
    """Return JWKS from cache when fresh, otherwise fetch under a single-flight lock.

    Raises HTTPException 503 when JWKS cannot be retrieved or accepted.
    """
    global _jwks_cache, _jwks_fetched_at

    if not force and _cache_is_fresh():
        return _jwks_cache  # type: ignore[return-value]

    async with _jwks_lock:
        # Re-check after acquiring the lock: another coroutine may have refreshed.
        if not force and _cache_is_fresh():
            return _jwks_cache  # type: ignore[return-value]

        settings = get_settings()
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(settings.jwks_url)
        except httpx.HTTPError as exc:
            raise _jwks_unavailable(exc) from exc

        if response.status_code != status.HTTP_200_OK:
            raise _jwks_unavailable(
                httpx.HTTPStatusError(
                    f"JWKS endpoint returned {response.status_code}",
                    request=response.request,
                    response=response,
                )
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise _jwks_unavailable(exc) from exc

        keys = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(keys, list) or not keys:
            raise _jwks_unavailable(ValueError("JWKS payload has no usable keys"))

        _jwks_cache = payload
        _jwks_fetched_at = time.monotonic()
        return payload


def _find_key(jwks: dict, key_id: str | None) -> dict | None:
    return next((key for key in jwks["keys"] if key.get("kid") == key_id), None)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    token = credentials.credentials
    settings = get_settings()
    jwks = await _fetch_jwks()

    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise _invalid_token(exc) from exc

    key_id = unverified_header.get("kid")
    matching_key = _find_key(jwks, key_id)
    if matching_key is None:
        # Possible key rotation: exactly one immediate refetch, then reject.
        jwks = await _fetch_jwks(force=True)
        matching_key = _find_key(jwks, key_id)
        if matching_key is None:
            raise _invalid_token()

    try:
        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(matching_key)
        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=settings.SUPABASE_AUDIENCE,
        )
    except jwt.PyJWTError as exc:
        raise _invalid_token(exc) from exc

    return payload
