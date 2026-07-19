"""Shared pytest fixtures: RS256 keypair, JWKS builder, token signer, ASGI client."""

import json
import os
import time
from collections.abc import Callable

# Test environment must be in place before any src.* import triggers Settings.
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://test:test@localhost:5432/test")
os.environ.setdefault("SUPABASE_URL", "https://supabase.test")
os.environ.setdefault("SUPABASE_ANON_KEY", "test-anon-key")
os.environ.setdefault("SUPABASE_JWKS_URL", "https://supabase.test/auth/v1/keys")
os.environ.setdefault("SUPABASE_AUDIENCE", "authenticated")

import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

JWKS_URL = os.environ["SUPABASE_JWKS_URL"]
DEFAULT_KID = "test-kid"
DEFAULT_SUB = "user-123"


@pytest.fixture(scope="session")
def private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def jwks_factory(private_key: rsa.RSAPrivateKey) -> Callable[[str], dict]:
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))

    def build(kid: str = DEFAULT_KID) -> dict:
        jwk = {**public_jwk, "kid": kid, "use": "sig", "alg": "RS256"}
        return {"keys": [jwk]}

    return build


@pytest.fixture(scope="session")
def auth_header(private_key: rsa.RSAPrivateKey) -> Callable[..., dict[str, str]]:
    """Sign a Supabase-shaped RS256 token and return an Authorization header."""

    def make(kid: str = DEFAULT_KID, extra_claims: dict | None = None) -> dict[str, str]:
        now = int(time.time())
        claims = {
            "sub": DEFAULT_SUB,
            "aud": os.environ["SUPABASE_AUDIENCE"],
            "iat": now,
            "exp": now + 3600,
        }
        if extra_claims:
            claims.update(extra_claims)
        token = pyjwt.encode(claims, private_key, algorithm="RS256", headers={"kid": kid})
        return {"Authorization": f"Bearer {token}"}

    return make


@pytest.fixture(autouse=True)
def reset_jwks_cache():
    from src.common.security.jwt import _reset_jwks_cache_for_testing

    _reset_jwks_cache_for_testing()
    yield
    _reset_jwks_cache_for_testing()


@pytest.fixture
async def client() -> httpx.AsyncClient:
    from src.main import app

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http_client:
        yield http_client
