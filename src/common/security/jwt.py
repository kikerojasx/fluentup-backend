import httpx
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from src.config.settings import get_settings

security = HTTPBearer()


async def _fetch_jwks() -> dict:
    settings = get_settings()
    async with httpx.AsyncClient() as client:
        response = await client.get(settings.jwks_url)
        response.raise_for_status()
        return response.json()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    token = credentials.credentials
    jwks = await _fetch_jwks()

    try:
        unverified_header = jwt.get_unverified_header(token)
        key_id = unverified_header.get("kid")
        matching_key = next((key for key in jwks["keys"] if key.get("kid") == key_id), None)
        if matching_key is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token inválido: kid no encontrado",
                headers={"WWW-Authenticate": "Bearer"},
            )
        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(matching_key)
        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=settings.SUPABASE_AUDIENCE,
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    return payload
