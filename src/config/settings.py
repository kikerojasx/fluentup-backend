from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings

DEFAULT_ALLOWED_ORIGINS: List[str] = ["http://localhost:3000"]
DEFAULT_SUPABASE_AUDIENCE: str = "authenticated"


class Settings(BaseSettings):
    APP_NAME: str = "FluentUp API"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False

    DATABASE_URL: str
    SUPABASE_URL: str
    SUPABASE_ANON_KEY: str
    SUPABASE_JWKS_URL: str | None = None
    SUPABASE_AUDIENCE: str = DEFAULT_SUPABASE_AUDIENCE
    ALLOWED_ORIGINS: List[str] = DEFAULT_ALLOWED_ORIGINS

    @property
    def jwks_url(self) -> str:
        if self.SUPABASE_JWKS_URL:
            return self.SUPABASE_JWKS_URL
        return f"{self.SUPABASE_URL}/auth/v1/keys"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache
def get_settings() -> Settings:
    return Settings()
