"""Auth controller.

FluentUp uses Supabase Auth on the frontend. The backend only validates JWTs
and exposes a /me endpoint to retrieve the authenticated user payload.
"""
from fastapi import APIRouter, Depends

from src.common.security.jwt import get_current_user

router = APIRouter()


@router.get("/me")
async def get_me(user: dict = Depends(get_current_user)):
    return user
