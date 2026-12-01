"""FastAPI management/health entrypoint for the SentinelShield AI Zero Trust broker."""

from datetime import UTC, datetime

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from sentinelshield import __version__
from sentinelshield.broker.hooks import get_proxy
from sentinelshield.config import Settings, get_settings


class HealthResponse(BaseModel):
    """Response schema for the broker health check endpoint."""

    status: str = Field(..., description="Overall broker health status.")
    service: str = Field(..., description="Configured service name.")
    version: str = Field(..., description="Broker package version.")
    environment: str = Field(..., description="Active deployment environment.")
    offline_mode: bool = Field(..., description="Whether offline-only execution is enforced.")
    timestamp: datetime = Field(..., description="Current UTC timestamp.")


class PolicyReloadResponse(BaseModel):
    """Response schema for runtime policy reload requests."""

    status: str
    policy_version: str
    agent_overrides: int
    resource_rules: int


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the SentinelShield AI FastAPI management application."""
    resolved_settings = settings or get_settings()

    application = FastAPI(
        title=resolved_settings.app_name,
        version=__version__,
        description=(
            "Open-source Zero Trust security broker for autonomous AI agents "
            "and MCP tool calls."
        ),
    )

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health_check() -> HealthResponse:
        """Return current service health and runtime metadata."""
        return HealthResponse(
            status="healthy",
            service=resolved_settings.app_name,
            version=__version__,
            environment=resolved_settings.environment,
            offline_mode=resolved_settings.offline_mode,
            timestamp=datetime.now(UTC),
        )

    @application.post("/policy/reload", response_model=PolicyReloadResponse, tags=["policy"])
    async def reload_policy() -> PolicyReloadResponse:
        """Trigger immediate runtime reload of custom least-privilege policies."""
        proxy = get_proxy()
        loaded = proxy.policy_engine.load_policies(force=True)
        proxy.audit_logger.record_policy_reload(proxy.policy_engine.policy_path, loaded.version)
        return PolicyReloadResponse(
            status="reloaded",
            policy_version=loaded.version,
            agent_overrides=len(loaded.agents),
            resource_rules=len(loaded.resource_rules),
        )

    return application


app = create_app()


def run() -> None:
    """Start the FastAPI management service using uvicorn."""
    settings = get_settings()
    uvicorn.run(
        "sentinelshield.main:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    run()
