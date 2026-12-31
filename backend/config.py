"""Application configuration loaded from environment variables / .env."""

from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- App -----------------------------------------------------------------
    app_name: str = "PromptGuard Scan"
    environment: str = "development"
    database_path: str = "promptguard.db"
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:8000"])
    # Only enable behind a trusted reverse proxy that overwrites X-Forwarded-For.
    trust_proxy_headers: bool = False

    # --- LLM judge (OpenAI-compatible) --------------------------------------
    judge_api_base: str = "https://api.openai.com/v1"
    judge_api_key: SecretStr | None = None
    judge_model: str = "gpt-4o-mini"
    judge_timeout_seconds: float = 30.0
    judge_max_retries: int = Field(default=2, ge=0, le=5)
    judge_max_response_chars: int = Field(default=4000, ge=500, le=20000)

    # --- Target scanning ------------------------------------------------------
    target_timeout_seconds: float = Field(default=20.0, gt=0, le=120)
    target_max_response_bytes: int = Field(default=64_000, ge=1_000, le=1_000_000)
    scan_concurrency: int = Field(default=3, ge=1, le=10)
    max_active_scans: int = Field(default=5, ge=1, le=50)
    allowed_target_ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443])
    # DEV ONLY: allows loopback/private targets (e.g. a local mock bot).
    allow_private_targets: bool = False

    # --- Rate limiting (scan creation, per client IP) -------------------------
    rate_limit_requests: int = Field(default=5, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)

    @field_validator("judge_api_base")
    @classmethod
    def _strip_trailing_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
