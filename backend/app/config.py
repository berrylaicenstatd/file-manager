"""Runtime configuration. Key material is never stored on this object."""

from __future__ import annotations

from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+psycopg://files@postgres:5432/files"
    redis_url: str = "redis://redis:6379/0"
    storage_path: str = "./data/storage"
    work_path: str = "./data/work"
    environment: str = "development"
    log_level: str = "INFO"

    session_ttl_seconds: int = 60 * 60 * 12
    session_cookie_name: str = "session"
    session_cookie_secure: bool = False
    session_secret: str = ""

    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_uri: str = ""
    oidc_scopes: str = "openid profile email"
    oidc_label: str = "SSO"

    max_upload_bytes: int = 2 * 1024 * 1024 * 1024
    max_extract_bytes: int = 10 * 1024 * 1024 * 1024
    max_extract_files: int = 10_000
    max_extract_ratio: int = 100
    max_extract_seconds: int = 600
    max_extract_memory_mb: int = 1024

    clamav_host: str = ""
    clamav_port: int = 3310

    bootstrap_admin_username: str = ""
    bootstrap_admin_password: str = ""

    extract_transport: str = "inline"
    extract_socket_path: str = "/ipc/extract.sock"
    token_ttl_seconds: int = 900

    kek_current_version: str = ""
    kek_file: str = ""

    cors_origins: str = ""

    @model_validator(mode="before")
    @classmethod
    def blank_env_is_unset(cls, data: object) -> object:
        if isinstance(data, dict):
            return {key: value for key, value in data.items() if value not in ("", None)}
        return data

    @model_validator(mode="after")
    def production_requires_https_cookie(self) -> "Settings":
        if self.environment.strip().lower() == "production" and not self.session_cookie_secure:
            raise ValueError(
                "ENVIRONMENT=production requires SESSION_COOKIE_SECURE=true. "
                "Use: docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile https up --build"
            )
        return self

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_client_secret and self.oidc_redirect_uri)

    def __repr__(self) -> str:
        return f"Settings(environment={self.environment!r}, storage_path={self.storage_path!r})"


@lru_cache
def get_settings() -> Settings:
    return Settings()
