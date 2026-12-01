"""Zero Trust decision and plain-language explanation engine."""

from sentinelshield.config import Settings
from sentinelshield.detection.detector import DetectionResult
from sentinelshield.models.decision import BrokerDecision, DecisionType
from sentinelshield.policy.engine import PolicyEvaluation
from sentinelshield.risk.engine import RiskAssessment


class DecisionEngine:
    """Maps policy, detection, and risk signals to ALLOW, MONITOR, STEP_UP, or BLOCK."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings

    def decide(
        self,
        assessment: RiskAssessment,
        policy: PolicyEvaluation,
        detection: DetectionResult,
    ) -> BrokerDecision:
        """Produce a BrokerDecision with human-readable explanation and remediation."""
        signals = list(dict.fromkeys([*detection.signals, *assessment.factors]))
        block_threshold = self._settings.block_threshold if self._settings else 0.80
        step_up_threshold = self._settings.step_up_threshold if self._settings else 0.60
        monitoring_threshold = self._settings.monitoring_threshold if self._settings else 0.30

        # 1. Hard blocks: policy denial or critical security threat signals
        if not policy.allowed:
            return BrokerDecision(
                action=DecisionType.BLOCK,
                risk_score=assessment.risk_score,
                trust_score=assessment.trust_score,
                explanation=policy.reason or "Blocked by Zero Trust least-privilege policy.",
                triggered_signals=signals,
                policy_ids=policy.policy_ids,
                remediation="Verify agent role authorization and resource classification policy.",
            )

        if (
            detection.exfiltration_detected
            or detection.privilege_escalation_detected
            or detection.tool_abuse_detected
            or detection.prompt_injection_detected
        ):
            reason_text = "; ".join(detection.reasons) if detection.reasons else "Security threat detected."
            return BrokerDecision(
                action=DecisionType.BLOCK,
                risk_score=max(assessment.risk_score, block_threshold),
                trust_score=min(assessment.trust_score, round(1.0 - block_threshold, 3)),
                explanation=reason_text,
                triggered_signals=signals,
                policy_ids=policy.policy_ids,
                remediation="Investigate flagged run for prompt injection, exfiltration, or privilege escalation.",
            )

        if assessment.risk_score >= block_threshold:
            return BrokerDecision(
                action=DecisionType.BLOCK,
                risk_score=assessment.risk_score,
                trust_score=assessment.trust_score,
                explanation=f"Risk score {assessment.risk_score:.2f} exceeded block threshold ({block_threshold:.2f}).",
                triggered_signals=signals,
                policy_ids=policy.policy_ids,
                remediation="Review session risk factors before re-attempting operation.",
            )

        # 2. Human-in-the-loop step-up only when explicitly warranted
        if policy.require_step_up or assessment.risk_score >= step_up_threshold:
            return BrokerDecision(
                action=DecisionType.STEP_UP,
                risk_score=assessment.risk_score,
                trust_score=assessment.trust_score,
                explanation=f"Human approval required: {policy.reason} (risk={assessment.risk_score:.2f}).",
                triggered_signals=signals,
                policy_ids=policy.policy_ids,
                remediation="Approve only if the operation matches an explicit authorized business request.",
            )

        # 3. Monitoring for elevated sensitivity or untrusted external reads
        if policy.monitor or detection.signals or assessment.risk_score >= monitoring_threshold:
            return BrokerDecision(
                action=DecisionType.MONITOR,
                risk_score=assessment.risk_score,
                trust_score=assessment.trust_score,
                explanation=f"Allowed with monitoring: {policy.reason}.",
                triggered_signals=signals,
                policy_ids=policy.policy_ids,
                remediation="Retain telemetry for SOC correlation.",
            )

        # 4. Clean low-risk authorization
        return BrokerDecision(
            action=DecisionType.ALLOW,
            risk_score=assessment.risk_score,
            trust_score=assessment.trust_score,
            explanation=policy.reason or "Allowed under Zero Trust least-privilege policy.",
            triggered_signals=signals,
            policy_ids=policy.policy_ids,
        )

    @staticmethod
    def supported_decisions() -> tuple[DecisionType, ...]:
        """Return all supported Zero Trust decision states."""
        return (
            DecisionType.ALLOW,
            DecisionType.MONITOR,
            DecisionType.STEP_UP,
            DecisionType.BLOCK,
        )
