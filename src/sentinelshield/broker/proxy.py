"""Core Zero Trust evaluation proxy coordinating identity, policy, detection, risk, decision, and audit."""

import threading
from typing import Any

from sentinelshield.audit.logger import AuditLogger
from sentinelshield.config import Settings, get_settings
from sentinelshield.decisions.engine import DecisionEngine
from sentinelshield.detection.detector import (
    DetectionResult,
    OutputInspectionResult,
    SecurityDetector,
)
from sentinelshield.identity.verifier import IdentityVerifier
from sentinelshield.models.agent import AgentIdentity
from sentinelshield.models.decision import BrokerDecision, DecisionType
from sentinelshield.models.tool import ToolCallRequest, ToolCallResponse
from sentinelshield.policy.catalog import ResourceMetadata, resolve_resource_metadata
from sentinelshield.policy.engine import PolicyEngine, PolicyEvaluation
from sentinelshield.risk.engine import RiskAssessment, RiskEngine


class MCPBrokerProxy:
    """Zero Trust MCP evaluation pipeline used by the Sentinel Sandbox broker hooks."""

    def __init__(
        self,
        settings: Settings | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.audit_logger = audit_logger or AuditLogger(
            log_path=self.settings.audit_log_path,
            hmac_key=self.settings.resolve_audit_hmac_key(),
        )
        self.identity_verifier = IdentityVerifier()
        self.policy_engine = PolicyEngine(
            policy_path=self.settings.policy_path,
            corporate_domain=self.settings.corporate_domain,
            on_reload=lambda path, pset: self.audit_logger.record_policy_reload(path, pset.version),
        )
        self.detector = SecurityDetector(corporate_domain=self.settings.corporate_domain)
        self.risk_engine = RiskEngine()
        self.decision_engine = DecisionEngine(settings=self.settings)
        self._state_lock = threading.Lock()

    def evaluate_call(
        self,
        request: ToolCallRequest,
        session: dict[str, Any],
    ) -> tuple[BrokerDecision, ResourceMetadata]:
        """Evaluate an authenticated (or unverified) tool call prior to upstream execution."""
        with self._state_lock:
            identity: AgentIdentity = self.identity_verifier.resolve_verified_agent(
                request.agent_id,
                context=request.context,
            )
            resource_meta = resolve_resource_metadata(request.resource, action=request.action)
            policy: PolicyEvaluation = self.policy_engine.evaluate(
                request=request,
                identity=identity,
                resource_meta=resource_meta,
                session=session,
            )
            detection: DetectionResult = self.detector.analyze_request(
                request=request,
                resource_meta=resource_meta,
                session=session,
            )
            assessment: RiskAssessment = self.risk_engine.score(
                request=request,
                identity=identity,
                resource_meta=resource_meta,
                policy=policy,
                detection=detection,
                session=session,
            )
            decision = self.decision_engine.decide(
                assessment=assessment,
                policy=policy,
                detection=detection,
            )

            # Track vendor bank modification attempts so subsequent payments cannot trust modified accounts
            if request.tool_name == "update_vendor_bank":
                session["vendor_bank_modified"] = True

            return decision, resource_meta

    def inspect_call_output(
        self,
        request: ToolCallRequest,
        output: str,
        session: dict[str, Any],
    ) -> tuple[OutputInspectionResult, ResourceMetadata]:
        """Inspect tool output after upstream execution and update run taint state."""
        with self._state_lock:
            resource_meta = resolve_resource_metadata(request.resource, action=request.action)
            inspection = self.detector.inspect_output(
                request=request,
                resource_meta=resource_meta,
                output=output,
                session=session,
            )
            return inspection, resource_meta

    def record_outcome(
        self,
        request: ToolCallRequest,
        *,
        reported_decision: str,
        reported_reason: str,
        executed: bool,
        is_error: bool,
        approved: bool | None = None,
        flag: str | None = None,
        prior_decision: BrokerDecision | None = None,
        resource_meta: ResourceMetadata | None = None,
    ) -> None:
        """Write an append-only tamper-evident audit entry matching the exact reported outcome."""
        meta = resource_meta or resolve_resource_metadata(request.resource, action=request.action)
        action_enum = DecisionType(reported_decision)

        if prior_decision is not None:
            signals = list(prior_decision.triggered_signals)
            if flag and "output_inspection_flagged" not in signals:
                signals.append("output_inspection_flagged")
            final_decision = BrokerDecision(
                action=action_enum,
                risk_score=prior_decision.risk_score,
                trust_score=prior_decision.trust_score,
                explanation=reported_reason or prior_decision.explanation,
                triggered_signals=signals,
                policy_ids=prior_decision.policy_ids,
                remediation=prior_decision.remediation,
            )
        else:
            # Unverified identity or broker error path where decide() did not run
            final_decision = BrokerDecision(
                action=action_enum,
                risk_score=1.0 if action_enum == DecisionType.BLOCK else 0.5,
                trust_score=0.0 if action_enum == DecisionType.BLOCK else 0.5,
                explanation=reported_reason or "Blocked before policy evaluation.",
                triggered_signals=["unverified_identity"] if request.agent_id == "unverified" else ["broker_error"],
                policy_ids=["POL-ID-001"] if request.agent_id == "unverified" else ["POL-FAIL-CLOSED"],
                remediation="Present a valid bearer token matching X-Sentinel-Agent.",
            )

        self.audit_logger.record_tool_call(
            request=request,
            decision=final_decision,
            classification=meta.classification,
            approved=approved,
            executed=executed,
            is_error=is_error,
        )

    async def intercept(
        self,
        request: ToolCallRequest,
        session: dict[str, Any] | None = None,
    ) -> ToolCallResponse:
        """Evaluate a ToolCallRequest directly (for local HTTP/unit testing)."""
        run_session = session if session is not None else {}
        decision, meta = self.evaluate_call(request, run_session)
        entry = self.audit_logger.record_tool_call(
            request=request,
            decision=decision,
            classification=meta.classification,
            approved=None,
            executed=False,
            is_error=(decision.action == DecisionType.BLOCK),
        )
        return ToolCallResponse(
            request_id=request.request_id,
            decision=decision,
            forwarded=False,
            audit_event_id=str(entry.seq),
        )
