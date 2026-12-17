"""Configuration. Secrets come only from the environment — never from code, never from the DB.

Secrets are SecretStr so repr()/str()/validation errors can never echo them
into logs or tracebacks. Numeric/path settings are range-checked so a typo
(or a tampered .env) cannot make the bot warn on every message or write its
SQLite DB over an arbitrary file.
"""
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8",
                                      extra="ignore", hide_input_in_errors=True)
    discord_token: SecretStr = SecretStr("")
    discord_guild_id: int | None = None
    discord_alert_channel_id: int | None = None  # mod-only channel for risk-3 alerts
    warn_threshold: int = Field(default=2, ge=1, le=3)  # risk level that triggers a public warning
    database_path: str = "data/verix.db"
    retention_days: int = Field(default=90, ge=7, le=3650)  # detections auto-pruned after this
    log_level: str = "INFO"
    cloud_ai_enabled: bool = False
    cloud_ai_provider: str = ""
    cloud_ai_api_key: SecretStr = SecretStr("")

    @field_validator("log_level")
    @classmethod
    def _log_level_ok(cls, v: str) -> str:
        v = str(v).upper()
        if v not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("LOG_LEVEL must be DEBUG/INFO/WARNING/ERROR/CRITICAL")
        return v

    @field_validator("database_path")
    @classmethod
    def _database_path_ok(cls, v: str) -> str:
        if not v or "\x00" in v:
            raise ValueError("DATABASE_PATH is empty or invalid")
        p = Path(v)
        if p.suffix not in {".db", ".sqlite", ".sqlite3"}:
            raise ValueError("DATABASE_PATH must end in .db/.sqlite/.sqlite3")
        if p.is_absolute():
            roots = (Path.cwd().resolve(), Path.home().resolve())
            if not any(p.resolve().is_relative_to(r) for r in roots):
                raise ValueError("DATABASE_PATH must live under the project dir or home dir")
        elif ".." in p.parts:
            raise ValueError("DATABASE_PATH must not contain '..'")
        return v

    @property
    def has_discord_token(self) -> bool:
        return bool(self.discord_token.get_secret_value().strip())


settings = Settings()
