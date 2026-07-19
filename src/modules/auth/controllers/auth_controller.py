from fastapi import APIRouter, Depends

from src.common.security.jwt import get_current_user

router = APIRouter()


@router.get("/me")
async def get_me(user: dict = Depends(get_current_user)):
    return user
