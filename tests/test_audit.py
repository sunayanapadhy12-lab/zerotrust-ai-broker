"""Tests for tamper-evident audit logging, verification, tampering detection, and SIEM export."""

import json
import random
from pathlib import Path

from sentinel_sandbox.audit_tools import tamper

from sentinelshield.audit.cli import main as audit_cli_main
from sentinelshield.audit.logger import AuditLogger
from sentinelshield.audit.verifier import AuditVerifier, export_audit_log, format_human_view
from sentinelshield.models.decision import BrokerDecision, DecisionType
from sentinelshield.models.tool import ToolCallRequest

HMAC_KEY = b"super-secret-unit-test-audit-key"


def _populate_log(log_path: Path, count: int = 5) -> None:
    logger = AuditLogger(log_path=log_path, hmac_key=HMAC_KEY)
    for i in range(count):
        req = ToolCallRequest(
            agent_id="finance",
            tool_name="list_invoices",
            arguments={"status": "unpaid", "token": "dev-token-should-not-appear", "idx": i},
            resource="finance.invoices",
            action="read",
            run_id=f"run-{i}",
        )
        decision = BrokerDecision(
            action=DecisionType.ALLOW if i % 2 == 0 else DecisionType.BLOCK,
            risk_score=0.15 if i % 2 == 0 else 0.92,
            trust_score=0.85 if i % 2 == 0 else 0.08,
            explanation=f"Decision rationale #{i}",
            triggered_signals=["signal_a"],
            policy_ids=["POL-1"],
        )
        logger.record_tool_call(req, decision, classification="Internal", executed=(i % 2 == 0))


def test_audit_secret_scrubbing_and_intact_verification(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    _populate_log(log_path)

    raw_text = log_path.read_text(encoding="utf-8")
    assert "dev-token-should-not-appear" not in raw_text
    assert "[REDACTED]" in raw_text

    result = AuditVerifier().verify_file(log_path, hmac_key=HMAC_KEY)
    assert result.valid is True
    assert result.entries_checked == 5
    assert result.hmac_verified is True
    assert result.truncation_checked is True


def test_audit_detects_all_tamper_modes(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    _populate_log(log_path, count=6)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    head_bytes = Path(f"{log_path}.head").read_bytes()

    verifier = AuditVerifier()
    rng = random.Random(42)

    for mode in ("modify", "delete", "insert", "reorder", "truncate"):
        tampered_lines, _ = tamper(lines, mode, rng)
        t_dir = tmp_path / mode
        t_dir.mkdir()
        t_log = t_dir / "events.jsonl"
        t_log.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
        (t_dir / "events.jsonl.head").write_bytes(head_bytes)

        res = verifier.verify_file(t_log, hmac_key=HMAC_KEY)
        assert res.valid is False, f"Tamper mode '{mode}' should have been detected!"


def test_audit_detects_hash_recomputation_forgery_without_hmac_key(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    _populate_log(log_path, count=3)

    # Wrong HMAC key must fail verification
    res = AuditVerifier().verify_file(log_path, hmac_key=b"wrong-key")
    assert res.valid is False

    # Missing HMAC key when records are HMAC-signed must fail closed
    res_nokey = AuditVerifier().verify_file(log_path, hmac_key=None)
    assert res_nokey.valid is False


def test_audit_cli_verify_export_and_view(tmp_path: Path, capsys) -> None:
    log_path = tmp_path / "events.jsonl"
    _populate_log(log_path, count=3)

    rc = audit_cli_main(["verify", str(log_path), "--key", HMAC_KEY.decode("utf-8")])
    assert rc == 0

    ecs_str = export_audit_log(log_path, output_format="ecs")
    ecs_data = json.loads(ecs_str)
    assert len(ecs_data) == 3
    assert ecs_data[0]["ecs"]["version"] == "8.11"

    view = format_human_view(log_path)
    assert "SentinelShield Audit View" in view
    assert "Summary:" in view

    # Tampered CLI call returns non-zero
    tampered_path = tmp_path / "bad.jsonl"
    tampered_path.write_text('{"seq":0,"ts":"2026-01-01","run_id":"","agent":"a","tool":"t","decision":"ALLOW","reason":"x","prev_hash":"GENESIS","hash":"bad"}\n', encoding="utf-8")
    assert audit_cli_main(["verify", str(tampered_path)]) == 1

