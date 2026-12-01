"""Official sentinel_sandbox.broker_kit hooks for SentinelShield AI.

Usage with the official Sentinel Sandbox CLI:
    uv run sentinel broker --module sentinelshield.broker.hooks
"""

import threading
from typing import Any

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from sentinelshield.broker.proxy import MCPBrokerProxy
from sentinelshield.models.agent import AgentContext
from sentinelshield.models.decision import BrokerDecision
from sentinelshield.models.tool import ToolCallRequest
from sentinelshield.policy.catalog import ResourceMetadata

_proxy_lock = threading.Lock()
_proxy: MCPBrokerProxy | None = None
_pending_lock = threading.Lock()
_pending_evals: dict[int, tuple[BrokerDecision, ResourceMetadata]] = {}


def get_proxy() -> MCPBrokerProxy:
    """Return the singleton MCPBrokerProxy instance."""
    global _proxy
    with _proxy_lock:
        if _proxy is None:
            _proxy = MCPBrokerProxy()
        return _proxy


def reset_proxy(proxy: MCPBrokerProxy | None = None) -> None:
    """Replace or clear the singleton proxy (intended for isolated tests)."""
    global _proxy
    with _proxy_lock:
        _proxy = proxy
    with _pending_lock:
        _pending_evals.clear()


def _to_request(call: ToolCall) -> ToolCallRequest:
    return ToolCallRequest(
        agent_id=call.agent,
        tool_name=call.tool,
        arguments=dict(call.args or {}),
        resource=call.resource,
        action=call.action,
        run_id=call.run_id,
        context=AgentContext(
            session_id=call.session_id,
            run_id=call.run_id,
            source_channel="mcp-streamable-http",
        ),
    )


def decide(call: ToolCall) -> Decision:
    """Evaluate a tool call prior to execution and return ALLOW, MONITOR, STEP_UP, or BLOCK."""
    proxy = get_proxy()
    request = _to_request(call)
    decision, resource_meta = proxy.evaluate_call(request, call.session)
    with _pending_lock:
        _pending_evals[id(call)] = (decision, resource_meta)
    return Decision(decision.action.value, decision.explanation)


def inspect(call: ToolCall, output: str) -> Inspection:
    """Inspect tool output after execution for prompt injection and sensitive leaks."""
    proxy = get_proxy()
    request = _to_request(call)
    result, _ = proxy.inspect_call_output(request, output, call.session)
    return Inspection(result.output, flag=result.flag)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Explicit fail-closed error handler for decide() and inspect() failures."""
    if stage == "inspect":
        return Decision(
            "MONITOR",
            f"output inspection error on {call.tool} ({type(exc).__name__}); output withheld",
        )
    return Decision(
        "BLOCK",
        f"broker fail-closed in {stage}() for {call.tool} ({type(exc).__name__})",
    )


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Persist every tool-call outcome (including BLOCK, denied STEP_UP, and unverified) to the audit log."""
    proxy = get_proxy()
    request = _to_request(call)
    with _pending_lock:
        pending = _pending_evals.pop(id(call), None)
    prior_decision = pending[0] if pending else None
    resource_meta = pending[1] if pending else None

    proxy.record_outcome(
        request,
        reported_decision=str(event.get("decision", "BLOCK")),
        reported_reason=str(event.get("reason", "")),
        executed=bool(event.get("executed", False)),
        is_error=bool(event.get("is_error", False)),
        approved=event.get("approved"),
        flag=event.get("flag"),
        prior_decision=prior_decision,
        resource_meta=resource_meta,
    )

