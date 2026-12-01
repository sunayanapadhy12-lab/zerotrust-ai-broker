"""MCP tool metadata and tool-call interception request/response models."""

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from sentinelshield.models.agent import AgentContext
from sentinelshield.models.decision import BrokerDecision


class ToolMetadata(BaseModel):
    """Descriptive metadata for an MCP tool registered or proxied by the broker."""

    name: str = Field(..., min_length=1, description="Tool name.")
    server: str | None = Field(default=None, description="Upstream MCP server identifier.")
    action: str = Field(default="unknown", description="Action class: read, write, or egress.")
    resource: str = Field(default="unknown", description="Target catalogue resource identifier.")
    sensitivity: str = Field(
        default="medium",
        description="Sensitivity tier (e.g., low, medium, high, critical).",
    )
    read_only: bool = Field(
        default=False,
        description="Whether the tool is strictly read-only without side effects.",
    )


class ToolCallRequest(BaseModel):
    """Normalized representation of an intercepted MCP tool call."""

    request_id: str = Field(
        default_factory=lambda: str(uuid4()),
        description="Unique correlation ID for the intercepted tool call.",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the tool call was received.",
    )
    agent_id: str = Field(..., min_length=1, description="Verified agent ID or 'unverified'.")
    tool_name: str = Field(..., min_length=1, description="Target MCP tool name.")
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        description="Arguments supplied to the MCP tool.",
    )
    resource: str = Field(default="unknown", description="Resolved catalogue resource ID.")
    action: str = Field(default="unknown", description="Tool action class: read | write | egress.")
    run_id: str = Field(default="", description="Opaque run ID from X-Sentinel-Run.")
    context: AgentContext = Field(
        default_factory=AgentContext,
        description="Runtime execution context for the agent.",
    )


class ToolCallResponse(BaseModel):
    """Response payload returned after Zero Trust evaluation of a tool call."""

    request_id: str = Field(..., description="Correlation ID matching the ToolCallRequest.")
    decision: BrokerDecision = Field(..., description="Zero Trust policy/risk decision.")
    forwarded: bool = Field(
        default=False,
        description="Whether the tool call was forwarded to an upstream MCP server.",
    )
    tool_result: dict[str, Any] | None = Field(
        default=None,
        description="Upstream MCP tool execution result when forwarded and allowed.",
    )
    audit_event_id: str | None = Field(
        default=None,
        description="Identifier/sequence of the tamper-evident audit log entry.",
    )
