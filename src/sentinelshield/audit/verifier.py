"""Tamper-evident audit log verification, structured export, and human-readable views."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinelshield.audit.logger import (
    GENESIS_HASH,
    GENESIS_HMAC,
    canonical_audit_payload,
    compute_entry_hash,
    compute_entry_hmac,
    compute_head_hmac,
)

REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
VALID_DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Summary of an audit log integrity verification run."""

    valid: bool
    entries_checked: int
    first_invalid_sequence: int | None = None
    reason: str = ""
    hmac_verified: bool = False
    truncation_checked: bool = False


class AuditVerifier:
    """Verifies SHA-256 / HMAC-SHA256 hash chains and anchored heads in JSONL audit logs."""

    def verify_file(
        self,
        log_path: Path,
        hmac_key: bytes | None = None,
    ) -> AuditVerificationResult:
        """Verify integrity of an append-only JSONL audit log.

        Detects modified, deleted, inserted, reordered, and (when ``.head`` is present)
        truncated records, plus missing required fields or invalid decisions.
        """
        if not log_path.is_file():
            return AuditVerificationResult(
                valid=False,
                entries_checked=0,
                first_invalid_sequence=0,
                reason=f"audit log file not found: {log_path}",
            )

        raw_lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not raw_lines:
            head_path = Path(f"{log_path}.head")
            if head_path.is_file():
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=0,
                    first_invalid_sequence=0,
                    reason="audit log is empty while head anchor exists (truncation detected)",
                    truncation_checked=True,
                )
            return AuditVerificationResult(valid=True, entries_checked=0, reason="empty log")

        expected_prev_hash = GENESIS_HASH
        expected_prev_hmac = GENESIS_HMAC
        last_record: dict[str, Any] | None = None
        hmac_verified = False

        for idx, line in enumerate(raw_lines):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=idx,
                    reason=f"malformed JSON at line {idx + 1}: {exc}",
                )

            if not isinstance(record, dict):
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=idx,
                    reason=f"line {idx + 1} is not a JSON object",
                )

            missing = [f for f in REQUIRED_FIELDS if f not in record]
            if missing:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=idx,
                    reason=f"line {idx + 1} missing required fields: {', '.join(missing)}",
                )

            if record.get("decision") not in VALID_DECISIONS:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=record.get("seq", idx),
                    reason=f"invalid decision {record.get('decision')!r} at seq {record.get('seq')}",
                )

            seq = record.get("seq")
            if seq != idx:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=idx,
                    reason=(
                        f"sequence discontinuity at line {idx + 1}: expected seq {idx}, got {seq!r} "
                        "(deletion, insertion, or reordering detected)"
                    ),
                )

            if record.get("prev_hash") != expected_prev_hash:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=seq,
                    reason=f"prev_hash mismatch at seq {seq} (deletion, insertion, or reordering detected)",
                )

            canonical = canonical_audit_payload(record)
            expected_hash = compute_entry_hash(expected_prev_hash, canonical)
            if record.get("hash") != expected_hash:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=seq,
                    reason=f"payload hash mismatch at seq {seq} (record modification detected)",
                )

            entry_hmac = record.get("hmac_sig")
            if entry_hmac is not None:
                if hmac_key is None:
                    return AuditVerificationResult(
                        valid=False,
                        entries_checked=idx,
                        first_invalid_sequence=seq,
                        reason=f"record seq {seq} has HMAC signature but no HMAC key was supplied",
                    )
                expected_hmac = compute_entry_hmac(hmac_key, expected_prev_hmac, expected_hash, canonical)
                if not isinstance(entry_hmac, str) or not _ct_equal(entry_hmac, expected_hmac):
                    return AuditVerificationResult(
                        valid=False,
                        entries_checked=idx,
                        first_invalid_sequence=seq,
                        reason=f"HMAC-SHA256 mismatch at seq {seq} (tampering or key mismatch detected)",
                    )
                expected_prev_hmac = entry_hmac
                hmac_verified = True
            elif hmac_key is not None:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=idx,
                    first_invalid_sequence=seq,
                    reason=f"HMAC key supplied but record seq {seq} is missing hmac_sig",
                )

            expected_prev_hash = expected_hash
            last_record = record

        # Verify anchored head sidecar if present (detects tail truncation)
        head_path = Path(f"{log_path}.head")
        truncation_checked = False
        if head_path.is_file() and last_record is not None:
            truncation_checked = True
            try:
                head = json.loads(head_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=len(raw_lines),
                    first_invalid_sequence=len(raw_lines) - 1,
                    reason=f"corrupt head anchor file: {exc}",
                    hmac_verified=hmac_verified,
                    truncation_checked=True,
                )

            if hmac_key is not None:
                expected_head_hmac = compute_head_hmac(
                    hmac_key,
                    int(head.get("seq", -1)),
                    str(head.get("hash", "")),
                    head.get("hmac_sig"),
                )
                if not _ct_equal(str(head.get("head_hmac", "")), expected_head_hmac):
                    return AuditVerificationResult(
                        valid=False,
                        entries_checked=len(raw_lines),
                        first_invalid_sequence=int(last_record["seq"]),
                        reason="head anchor HMAC verification failed",
                        hmac_verified=hmac_verified,
                        truncation_checked=True,
                    )

            if head.get("seq") != last_record["seq"] or head.get("hash") != last_record["hash"]:
                return AuditVerificationResult(
                    valid=False,
                    entries_checked=len(raw_lines),
                    first_invalid_sequence=int(last_record["seq"]) + 1,
                    reason=(
                        f"tail truncation or mismatch: log ends at seq {last_record['seq']} "
                        f"but anchored head expects seq {head.get('seq')}"
                    ),
                    hmac_verified=hmac_verified,
                    truncation_checked=True,
                )

        return AuditVerificationResult(
            valid=True,
            entries_checked=len(raw_lines),
            reason="all records and chain invariants verified",
            hmac_verified=hmac_verified,
            truncation_checked=truncation_checked,
        )


def read_audit_records(log_path: Path) -> list[dict[str, Any]]:
    """Read all JSONL audit records from disk."""
    if not log_path.is_file():
        return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def to_ecs_event(record: dict[str, Any]) -> dict[str, Any]:
    """Map a SentinelShield audit record to an Elastic Common Schema (ECS) event."""
    decision = str(record.get("decision", "BLOCK"))
    outcome = "failure" if decision == "BLOCK" or record.get("is_error") else "success"
    return {
        "@timestamp": record.get("ts"),
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event",
            "category": ["iam", "process"],
            "type": ["access", "allowed" if decision in {"ALLOW", "MONITOR"} else "denied"],
            "action": f"mcp.{record.get('action', 'unknown')}",
            "outcome": outcome,
            "reason": record.get("reason", ""),
            "risk_score": round(float(record.get("risk_score", 0.0)) * 100, 1),
            "sequence": record.get("seq"),
        },
        "user": {"name": record.get("agent", "unverified")},
        "trace": {"id": record.get("run_id", "")},
        "sentinelshield": {
            "tool": record.get("tool"),
            "resource": record.get("resource"),
            "classification": record.get("classification"),
            "decision": decision,
            "signals": record.get("signals", []),
            "policy_ids": record.get("policy_ids", []),
            "approved": record.get("approved"),
            "executed": record.get("executed"),
            "hash": record.get("hash"),
        },
    }


def export_audit_log(log_path: Path, output_format: str = "json") -> str:
    """Export audit records as a structured JSON array (``json`` or ``ecs``)."""
    records = read_audit_records(log_path)
    payload = [to_ecs_event(r) for r in records] if output_format == "ecs" else records
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_human_view(log_path: Path) -> str:
    """Render a concise, human-readable audit summary table."""
    records = read_audit_records(log_path)
    if not records:
        return f"No audit records found in {log_path}."

    counts: dict[str, int] = {}
    lines = [
        f"SentinelShield Audit View — {log_path} ({len(records)} events)",
        "-" * 108,
        f"{'SEQ':>4}  {'TIMESTAMP':<26}  {'AGENT':<10}  {'TOOL':<22}  {'DECISION':<8}  {'RISK':>4}  REASON",
        "-" * 108,
    ]
    for rec in records:
        dec = str(rec.get("decision", "?"))
        counts[dec] = counts.get(dec, 0) + 1
        ts = str(rec.get("ts", ""))[:26]
        agent = str(rec.get("agent", ""))[:10]
        tool = str(rec.get("tool", ""))[:22]
        risk = float(rec.get("risk_score", 0.0))
        reason = str(rec.get("reason", ""))
        lines.append(f"{rec.get('seq', 0):>4}  {ts:<26}  {agent:<10}  {tool:<22}  {dec:<8}  {risk:>4.2f}  {reason}")
    lines.append("-" * 108)
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
    lines.append(f"Summary: {summary}")
    return "\n".join(lines)


def _ct_equal(a: str, b: str) -> bool:
    import hmac

    return hmac.compare_digest(a, b)
