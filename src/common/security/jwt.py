"""Supabase RS256 JWT validation with a TTL-bounded, single-flight JWKS cache."""

import asyncio
import logging
import time

import httpx
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from src.config.settings import get_settings

JWKS_CACHE_TTL_SECONDS: int = 900
# Bounds each JWKS fetch; also bounds how long the single-flight lock can be held.
JWKS_HTTP_TIMEOUT = httpx.Timeout(4.0, connect=2.0)
# After a fetch failure, skip network retries for this long: serve stale or fail fast.
JWKS_FAILURE_RETRY_SECONDS: float = 30.0
# Unknown-kid forced refetches are allowed at most once per this interval.
JWKS_KID_REFRESH_MIN_INTERVAL_SECONDS: float = 60.0
JWKS_UNAVAILABLE_DETAIL: str = "Servicio de autenticación no disponible"
INVALID_TOKEN_DETAIL: str = "Token inválido"

logger = logging.getLogger(__name__)

security = HTTPBearer()

_jwks_cache: dict | None = None
_jwks_fetched_at: float = 0.0
_jwks_last_failure_at: float = 0.0
_jwks_last_kid_refresh_at: float = 0.0
_jwks_lock = asyncio.Lock()


def _reset_jwks_cache_for_testing() -> None:
    global _jwks_cache, _jwks_fetched_at, _jwks_last_failure_at, _jwks_last_kid_refresh_at
    _jwks_cache = None
    _jwks_fetched_at = 0.0
    _jwks_last_failure_at = 0.0
    _jwks_last_kid_refresh_at = 0.0


def _jwks_unavailable(exc: Exception) -> HTTPException:
    logger.warning("JWKS unavailable: %r", exc)
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=JWKS_UNAVAILABLE_DETAIL,
    )


def _invalid_token(exc: Exception | None = None) -> HTTPException:
    if exc is not None:
        logger.debug("Invalid token: %r", exc)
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


def _handle_fetch_failure(exc: Exception) -> dict:
    """Record a JWKS fetch failure; serve the stale cache when one exists."""
    global _jwks_last_failure_at
    _jwks_last_failure_at = time.monotonic()
    if _jwks_cache is not None:
        logger.warning("JWKS fetch failed (%r); serving stale cache", exc)
        return _jwks_cache
    raise _jwks_unavailable(exc) from exc


async def _fetch_jwks(force: bool = False) -> dict:
    """Return JWKS from cache when fresh, otherwise fetch under a single-flight lock.

    Serves the stale cache when a refresh fails; raises HTTPException 503 when
    no JWKS can be retrieved or accepted.
    """
    global _jwks_cache, _jwks_fetched_at

    if not force and _cache_is_fresh():
        return _jwks_cache  # type: ignore[return-value]

    async with _jwks_lock:
        # Re-check after acquiring the lock: another coroutine may have refreshed.
        if not force and _cache_is_fresh():
            return _jwks_cache  # type: ignore[return-value]

        # Negative cache: skip the network while a recent failure is still hot.
        if time.monotonic() - _jwks_last_failure_at < JWKS_FAILURE_RETRY_SECONDS:
            if _jwks_cache is not None:
                logger.warning("JWKS fetch skipped (recent failure); serving stale cache")
                return _jwks_cache
            raise _jwks_unavailable(ValueError("JWKS fetch skipped after recent failure"))

        settings = get_settings()
        try:
            async with httpx.AsyncClient(timeout=JWKS_HTTP_TIMEOUT) as client:
                response = await client.get(settings.jwks_url)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            return _handle_fetch_failure(exc)

        try:
            payload = response.json()
        except ValueError as exc:
            return _handle_fetch_failure(exc)

        keys = payload.get("keys") if isinstance(payload, dict) else None
        if (
            not isinstance(keys, list)
            or not keys
            or not all(isinstance(key, dict) for key in keys)
        ):
            return _handle_fetch_failure(ValueError("JWKS payload has no usable keys"))

        _jwks_cache = payload
        _jwks_fetched_at = time.monotonic()
        return payload


def _find_key(jwks: dict, key_id: str | None) -> dict | None:
    return next((key for key in jwks["keys"] if key.get("kid") == key_id), None)


async def _refetch_for_unknown_kid() -> dict | None:
    """Force at most one JWKS refetch per interval for a possible key rotation.

    Returns the refreshed JWKS, or None when the refetch was throttled.
    """
    global _jwks_last_kid_refresh_at
    if (
        time.monotonic() - _jwks_last_kid_refresh_at
        < JWKS_KID_REFRESH_MIN_INTERVAL_SECONDS
    ):
        logger.info("Unknown-kid JWKS refetch throttled")
        return None
    _jwks_last_kid_refresh_at = time.monotonic()
    return await _fetch_jwks(force=True)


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
        # Possible key rotation: one throttled refetch, then reject.
        refreshed = await _refetch_for_unknown_kid()
        if refreshed is not None:
            matching_key = _find_key(refreshed, key_id)
        if matching_key is None:
            raise _invalid_token(ValueError(f"no JWKS key matches kid {key_id!r}"))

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
