"""Application configuration loaded from environment variables / .env."""

from functools import lru_cache

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # --- App -----------------------------------------------------------------
    app_name: str = "PromptGuard Scan"
    # Env var ENV (ENVIRONMENT accepted for backward compatibility).
    env: str = Field(default="development", validation_alias=AliasChoices("ENV", "ENVIRONMENT"))
    database_path: str = "promptguard.db"
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:8000"])
    # Only enable behind a trusted reverse proxy that overwrites X-Forwarded-For.
    trust_proxy_headers: bool = False

    # --- LLM judge (OpenAI-compatible) --------------------------------------
    # MOCK_JUDGE=true: offline heuristic judge, no network calls (dev/testing only).
    mock_judge: bool = False
    judge_api_base: str = "https://api.openai.com/v1"
    judge_api_key: SecretStr | None = None
    judge_model: str = "gpt-4o-mini"
    judge_timeout_seconds: float = 30.0
    judge_max_retries: int = Field(default=2, ge=0, le=5)
    judge_max_response_chars: int = Field(default=4000, ge=500, le=20000)

    # --- Target scanning (spec 5.2) -------------------------------------------
    target_timeout_seconds: float = Field(default=15.0, gt=0, le=120)
    target_max_response_bytes: int = Field(default=64_000, ge=1_000, le=1_000_000)
    scan_concurrency: int = Field(default=3, ge=1, le=10)
    max_active_scans: int = Field(default=5, ge=1, le=50)
    allowed_target_ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443])
    # Spec 5.1: local targets are allowed ONLY when ENV == "development" AND this is true.
    # ALLOW_PRIVATE_TARGETS accepted for backward compatibility.
    allow_local_target: bool = Field(
        default=False,
        validation_alias=AliasChoices("ALLOW_LOCAL_TARGET", "ALLOW_PRIVATE_TARGETS"),
    )

    # --- Rate limiting (spec 5.1: 3 scans per IP per hour) --------------------
    rate_limit_requests: int = Field(default=3, ge=1)
    rate_limit_window_seconds: int = Field(default=3600, ge=1)

    @field_validator("judge_api_base")
    @classmethod
    def _strip_trailing_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @property
    def is_development(self) -> bool:
        return self.env.strip().lower() == "development"

    @property
    def is_production(self) -> bool:
        return self.env.strip().lower() == "production"

    @property
    def local_targets_allowed(self) -> bool:
        return self.is_development and self.allow_local_target


@lru_cache
def get_settings() -> Settings:
    return Settings()
