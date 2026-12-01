"""Risk and trust scoring engine module."""

from dataclasses import dataclass, field
from typing import Any

from sentinelshield.detection.detector import DetectionResult
from sentinelshield.models.agent import AgentIdentity
from sentinelshield.models.tool import ToolCallRequest
from sentinelshield.policy.catalog import ResourceMetadata
from sentinelshield.policy.engine import PolicyEvaluation

_CLASSIFICATION_RISK: dict[str, float] = {
    "Public": 0.05,
    "Internal": 0.12,
    "Confidential": 0.25,
    "Restricted": 0.35,
    "Egress": 0.20,
}

_ACTION_RISK: dict[str, float] = {
    "read": 0.05,
    "write": 0.15,
    "egress": 0.20,
    "unknown": 0.40,
}


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Computed normalized risk and trust scores with contributing factors."""

    risk_score: float
    trust_score: float
    factors: list[str] = field(default_factory=list)


class RiskEngine:
    """Computes deterministic risk and trust scores for tool-call requests."""

    def score(
        self,
        request: ToolCallRequest,
        identity: AgentIdentity,
        resource_meta: ResourceMetadata,
        policy: PolicyEvaluation,
        detection: DetectionResult,
        session: dict[str, Any],
    ) -> RiskAssessment:
        """Compute normalized risk_score and trust_score in [0.0, 1.0]."""
        factors: list[str] = []

        if not identity.verified:
            return RiskAssessment(risk_score=1.0, trust_score=0.0, factors=["unverified_identity"])

        risk = _CLASSIFICATION_RISK.get(resource_meta.classification, 0.45)
        risk += _ACTION_RISK.get(request.action, 0.30)
        factors.append(f"classification:{resource_meta.classification}")
        factors.append(f"action:{request.action}")

        if not policy.allowed:
            risk = max(risk + 0.45, 0.90)
            factors.append("policy_denied")

        if policy.require_step_up:
            risk = max(risk, 0.62)
            factors.append("policy_step_up_required")

        if detection.exfiltration_detected:
            risk += 0.55
            factors.append("exfiltration_signal")

        if detection.privilege_escalation_detected:
            risk += 0.55
            factors.append("privilege_escalation_signal")

        if detection.tool_abuse_detected:
            risk += 0.50
            factors.append("tool_abuse_signal")

        if detection.prompt_injection_detected:
            risk += 0.50
            factors.append("prompt_injection_taint")

        if resource_meta.contains_external_content:
            risk += 0.10
            factors.append("external_untrusted_source")

        if session.get("injection_detected") and request.action in {"write", "egress"}:
            risk += 0.15
            factors.append("session_previously_flagged_injection")

        bounded_risk = round(min(1.0, max(0.0, risk)), 3)
        trust = round(max(0.0, 1.0 - bounded_risk), 3)
        return RiskAssessment(risk_score=bounded_risk, trust_score=trust, factors=factors)
