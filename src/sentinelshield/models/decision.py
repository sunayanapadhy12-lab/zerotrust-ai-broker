"""Zero Trust decision models aligned with the Sentinel Sandbox broker contract."""

from enum import StrEnum

from pydantic import BaseModel, Field


class DecisionType(StrEnum):
    """Official four-state Zero Trust enforcement outcomes."""

    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    STEP_UP = "STEP_UP"
    BLOCK = "BLOCK"


class BrokerDecision(BaseModel):
    """Structured enforcement decision with risk score and human-readable explanation."""

    action: DecisionType = Field(..., description="Zero Trust enforcement decision.")
    risk_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Normalized risk score in [0.0, 1.0] (higher means riskier).",
    )
    trust_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Normalized trust score in [0.0, 1.0] (higher means more trusted).",
    )
    explanation: str = Field(
        ...,
        min_length=1,
        description="Human-readable rationale explaining why this decision was made.",
    )
    triggered_signals: list[str] = Field(
        default_factory=list,
        description="Identifiers of detection or policy signals that contributed to the decision.",
    )
    policy_ids: list[str] = Field(
        default_factory=list,
        description="Policy rule identifiers evaluated for this decision.",
    )
    remediation: str = Field(
        default="",
        description="Recommended remediation or follow-up action when flagged or blocked.",
    )
