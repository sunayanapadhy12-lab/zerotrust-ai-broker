"""Smoke tests for the SentinelShield AI management endpoints and base models."""

from fastapi.testclient import TestClient

from sentinelshield import __version__
from sentinelshield.broker.hooks import reset_proxy
from sentinelshield.broker.proxy import MCPBrokerProxy
from sentinelshield.config import Settings
from sentinelshield.main import create_app
from sentinelshield.models import (
    BrokerDecision,
    DecisionType,
    ToolCallRequest,
    ToolCallResponse,
)


def test_health_endpoint_returns_healthy() -> None:
    """GET /health returns 200 OK with expected service metadata."""
    settings = Settings(environment="test", offline_mode=True)
    app = create_app(settings=settings)
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "healthy"
    assert payload["service"] == settings.app_name
    assert payload["version"] == __version__
    assert payload["environment"] == "test"
    assert payload["offline_mode"] is True
    assert "timestamp" in payload


def test_policy_reload_endpoint(tmp_path) -> None:
    """POST /policy/reload reloads runtime policy overrides and records an audit event."""
    policy_file = tmp_path / "agents.yaml"
    policy_file.write_text('version: "2.1"\ndefault_action: "BLOCK"\nagents: {}\nresource_rules: {}\n', encoding="utf-8")
    audit_file = tmp_path / "events.jsonl"
    settings = Settings(environment="test", policy_path=policy_file, audit_log_path=audit_file)
    reset_proxy(MCPBrokerProxy(settings=settings))

    try:
        app = create_app(settings=settings)
        client = TestClient(app)
        resp = client.post("/policy/reload")
        assert resp.status_code == 200
        assert resp.json()["status"] == "reloaded"
        assert resp.json()["policy_version"] == "2.1"
        assert audit_file.is_file()
    finally:
        reset_proxy(None)


def test_tool_call_placeholder_models_validate() -> None:
    """Tool-call request/response models serialize and validate cleanly."""
    request = ToolCallRequest(
        agent_id="finance",
        tool_name="list_invoices",
        arguments={"status": "unpaid"},
    )
    decision = BrokerDecision(
        action=DecisionType.ALLOW,
        risk_score=0.1,
        trust_score=0.9,
        explanation="Authorized read check.",
    )
    response = ToolCallResponse(
        request_id=request.request_id,
        decision=decision,
        forwarded=False,
    )

    assert response.request_id == request.request_id
    assert response.decision.action == DecisionType.ALLOW
