"""Least-privilege policy schema models."""

from pydantic import BaseModel, Field


class ResourceRule(BaseModel):
    """Runtime policy override targeting a specific resource ID."""

    resource: str = Field(..., min_length=1, description="Catalogue resource ID.")
    allowed_agents: list[str] = Field(
        default_factory=list,
        description="If non-empty, only these agents may access the resource.",
    )
    denied_agents: list[str] = Field(
        default_factory=list,
        description="Agents explicitly denied access to the resource.",
    )
    allowed_actions: list[str] = Field(
        default_factory=list,
        description="Optional restriction on action types (read, write, egress).",
    )
    require_step_up: bool = Field(
        default=False,
        description="Whether access to this resource always requires STEP_UP.",
    )
    reason: str = Field(default="", description="Policy rationale.")


class AgentPolicy(BaseModel):
    """Per-agent least-privilege policy override definition."""

    agent_id: str = Field(..., min_length=1, description="Agent identifier.")
    description: str = Field(default="", description="Human-readable role description.")
    allowed_tools: list[str] = Field(
        default_factory=list,
        description="Explicit allowlist of permitted MCP tool names.",
    )
    denied_tools: list[str] = Field(
        default_factory=list,
        description="Explicit denylist of prohibited MCP tool names.",
    )
    require_step_up_tools: list[str] = Field(
        default_factory=list,
        description="Tools that always require STEP_UP.",
    )
    max_risk_score: float = Field(
        default=0.80,
        ge=0.0,
        le=1.0,
        description="Maximum acceptable risk score before blocking.",
    )


class PolicySet(BaseModel):
    """Collection of agent and resource policies loaded from YAML configuration."""

    version: str = Field(default="1.0", description="Policy schema version.")
    default_action: str = Field(
        default="BLOCK",
        description="Zero Trust fail-closed default action for unmatched agents or tools.",
    )
    agents: dict[str, AgentPolicy] = Field(
        default_factory=dict,
        description="Mapping from agent_id to least-privilege AgentPolicy overrides.",
    )
    resource_rules: dict[str, ResourceRule] = Field(
        default_factory=dict,
        description="Mapping from resource_id to runtime ResourceRule overrides.",
    )
