"""Server configuration from environment / `.env` (pydantic-settings)."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(REPO_ROOT / ".env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    sentinel_env: str = "dev"
    sentinel_db_path: str = "./data/sentinel.db"
    sentinel_agent_token: SecretStr = SecretStr("")
    sentinel_cors_origins: str = "http://localhost:3000"
    sentinel_incident_window_min: int = 10
    sentinel_auto_investigate: bool = True
    sentinel_lab_root: str = "C:\\SentinelLab"
    # Not in .env.example: auto-detected when empty (see services/actions.server_ip).
    sentinel_server_ip: str = ""

    llm_provider: str = "anthropic"
    anthropic_api_key: SecretStr = SecretStr("")
    llm_model: str = "claude-opus-5-5"
    llm_effort: str = "medium"
    llm_max_tool_calls: int = 15
    llm_timeout_s: int = 120

    # Internal timings (seconds); tests shorten them.
    investigate_delay_s: float = Field(default=5.0, ge=0)
    host_offline_after_s: float = 30.0
    command_ttl_s: float = 120.0
    expiry_interval_s: float = 5.0
    host_status_interval_s: float = 5.0
    ws_ping_interval_s: float = 20.0

    @property
    def is_dev(self) -> bool:
        return self.sentinel_env.lower() == "dev"

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.sentinel_cors_origins.split(",") if o.strip()]

    @property
    def db_path(self) -> Path:
        path = Path(self.sentinel_db_path)
        return path if path.is_absolute() else Path.cwd() / path


@lru_cache
def get_settings() -> Settings:
    return Settings()
