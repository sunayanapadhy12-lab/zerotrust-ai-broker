"""Tamper-evident append-only audit log record models."""

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from sentinelshield.models.decision import DecisionType


class AuditEntry(BaseModel):
    """Single append-only audit log entry following docs/audit-contract.md.

    Required contract fields: ``seq``, ``ts``, ``run_id``, ``agent``, ``tool``,
    ``decision``, ``reason``.
    """

    seq: int = Field(..., ge=0, description="Zero-based monotonic sequence number.")
    ts: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="ISO 8601 UTC timestamp.",
    )
    run_id: str = Field(default="", description="X-Sentinel-Run identifier (empty if absent).")
    agent: str = Field(..., description="Verified agent ID, 'unverified', or 'system'.")
    tool: str = Field(..., description="Target MCP tool name or system event name.")
    decision: DecisionType = Field(..., description="Reported Zero Trust decision.")
    reason: str = Field(..., description="Plain-language explanation for the decision.")

    # Recommended explainability & forensic fields
    event_type: str = Field(default="tool_call", description="Audit record category.")
    args: dict[str, Any] = Field(default_factory=dict, description="Redacted tool arguments.")
    resource: str = Field(default="unknown", description="Resolved catalogue resource ID.")
    action: str = Field(default="unknown", description="Tool action class (read/write/egress).")
    classification: str = Field(default="Unknown", description="Resource data classification.")
    signals: list[str] = Field(default_factory=list, description="Triggered security signals.")
    policy_ids: list[str] = Field(default_factory=list, description="Matched policy rule IDs.")
    trust_score: float = Field(default=0.0, ge=0.0, le=1.0)
    risk_score: float = Field(default=1.0, ge=0.0, le=1.0)
    remediation: str = Field(default="", description="Suggested remediation guidance.")
    approved: bool | None = Field(default=None, description="Step-up approval outcome.")
    executed: bool = Field(default=False, description="Whether upstream tool execution occurred.")
    is_error: bool = Field(default=False, description="Whether the returned MCP result was an error.")

    # Tamper-evidence integrity fields
    prev_hash: str = Field(..., description="SHA-256 hex digest of the previous entry (or GENESIS).")
    hash: str = Field(..., description="SHA-256 hex digest of this entry's canonical payload.")
    hmac_sig: str | None = Field(
        default=None,
        description="Optional keyed HMAC-SHA256 chained signature over prev_hmac and payload.",
    )
