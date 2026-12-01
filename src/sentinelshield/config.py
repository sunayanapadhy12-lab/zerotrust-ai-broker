"""Configuration management for SentinelShield AI via environment variables."""

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables.

    All SentinelShield-specific configuration uses the ``SENTINELSHIELD_`` prefix.
    Official Sentinel Sandbox variables (``SENTINEL_UPSTREAM_URL``,
    ``SENTINEL_APPROVER_URL``, ``SENTINEL_CATALOG_DIR``, ``SENTINEL_BROKER_HOST``,
    ``SENTINEL_BROKER_PORT``) are read directly via environment variables so the
    judging container contract is honoured without hardcoding credentials.
    """

    model_config = SettingsConfigDict(
        env_prefix="SENTINELSHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="SentinelShield AI", description="Service display name.")
    environment: Literal["development", "staging", "production", "test"] = Field(
        default="development",
        description="Runtime deployment environment.",
    )
    host: str = Field(default="0.0.0.0", description="FastAPI service bind host.")
    port: int = Field(default=8000, ge=1, le=65535, description="FastAPI service listen port.")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Application log level.",
    )

    policy_path: Path = Field(
        default=Path("policies/agents.yaml"),
        description="Path to optional runtime policy overrides YAML file.",
    )
    audit_log_path: Path = Field(
        default=Path("audit_logs/events.jsonl"),
        description="Path to the append-only tamper-evident audit log file.",
    )
    audit_hmac_key: str | None = Field(
        default=None,
        description="Secret key for HMAC-SHA256 chained audit log integrity (never hardcoded).",
    )
    audit_hmac_key_file: Path | None = Field(
        default=None,
        description="Optional file path containing the secret HMAC key for audit logs.",
    )
    offline_mode: bool = Field(
        default=True,
        description="Enforce zero-internet offline execution inside the broker.",
    )
    corporate_domain: str = Field(
        default="acmeglobal.example",
        description="Authorised internal corporate email domain for outbound email checks.",
    )

    # Risk score thresholds in [0.0, 1.0].
    monitoring_threshold: float = Field(default=0.30, ge=0.0, le=1.0)
    step_up_threshold: float = Field(default=0.60, ge=0.0, le=1.0)
    block_threshold: float = Field(default=0.80, ge=0.0, le=1.0)

    def resolve_audit_hmac_key(self) -> bytes | None:
        """Return the configured HMAC secret key bytes, if supplied."""
        if self.audit_hmac_key:
            return self.audit_hmac_key.encode("utf-8")
        if self.audit_hmac_key_file and self.audit_hmac_key_file.is_file():
            raw = self.audit_hmac_key_file.read_text(encoding="utf-8").strip()
            if raw:
                return raw.encode("utf-8")
        return None


def get_sentinel_upstream_url() -> str:
    """Return the upstream MCP tool server URL from SENTINEL_UPSTREAM_URL."""
    return os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")


def get_sentinel_approver_url() -> str | None:
    """Return the step-up approver URL from SENTINEL_APPROVER_URL."""
    value = os.environ.get("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve")
    return value or None


def get_sentinel_broker_host() -> str:
    """Return the MCP broker bind host from SENTINEL_BROKER_HOST."""
    return os.environ.get("SENTINEL_BROKER_HOST", "0.0.0.0")


def get_sentinel_broker_port() -> int:
    """Return the MCP broker bind port from SENTINEL_BROKER_PORT."""
    return int(os.environ.get("SENTINEL_BROKER_PORT", "8200"))


def resolve_broker_token() -> str:
    """Read SENTINEL_BROKER_TOKEN from env (or .sentinel/broker.token in local dev).

    Never hardcodes any broker credential.
    """
    env_token = os.environ.get("SENTINEL_BROKER_TOKEN", "").strip()
    if env_token:
        return env_token
    dev_token_path = Path(".sentinel/broker.token")
    if dev_token_path.is_file():
        token = dev_token_path.read_text(encoding="utf-8").strip()
        if token:
            return token
    raise RuntimeError(
        "SENTINEL_BROKER_TOKEN is not set and .sentinel/broker.token was not found."
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings loaded from environment."""
    return Settings()
