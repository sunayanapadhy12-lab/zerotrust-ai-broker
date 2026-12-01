"""Agent identity and runtime context models."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AgentIdentity(BaseModel):
    """Represents a dynamically verified autonomous agent identity from the runtime catalogue."""

    agent_id: str = Field(..., min_length=1, description="Verified agent ID or 'unverified'.")
    name: str = Field(default="", description="Display name from runtime catalogue.")
    role: str = Field(default="unknown", description="Resolved agent role.")
    duties: str = Field(default="", description="Authorised agent duties from agents.yaml.")
    issuer: str | None = Field(default=None, description="Identity issuer or catalogue source.")
    verified: bool = Field(
        default=False,
        description="Whether dynamic identity verification succeeded.",
    )
    issued_at: datetime | None = Field(default=None, description="Verification timestamp.")
    expires_at: datetime | None = Field(default=None, description="Token or claim expiration time.")


class AgentContext(BaseModel):
    """Execution context attached to an agent request."""

    session_id: str | None = Field(default=None, description="Conversation or run session ID.")
    run_id: str | None = Field(default=None, description="X-Sentinel-Run identifier.")
    task_id: str | None = Field(default=None, description="Current task identifier.")
    source_channel: str | None = Field(
        default=None,
        description="Originating interface (e.g., mcp-streamable-http).",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional non-sensitive contextual metadata.",
    )
