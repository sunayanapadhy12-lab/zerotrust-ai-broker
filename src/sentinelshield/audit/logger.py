"""Tamper-evident append-only JSONL audit logger with SHA-256 and HMAC-SHA256 chaining."""

import hashlib
import hmac
import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinelshield.models.audit import AuditEntry
from sentinelshield.models.decision import BrokerDecision, DecisionType
from sentinelshield.models.tool import ToolCallRequest

GENESIS_HASH = "GENESIS"
GENESIS_HMAC = "GENESIS_HMAC"

_SENSITIVE_KEY_RE = re.compile(
    r"(?:token|secret|password|passwd|authorization|api[_-]?key|credential|hmac_key)",
    re.IGNORECASE,
)
_SENSITIVE_VAL_RE = re.compile(r"\b(?:dev-token-[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._-]{8,})\b")


def scrub_secrets(value: Any) -> Any:
    """Recursively redact credentials, bearer tokens, and secret fields before logging."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if _SENSITIVE_KEY_RE.search(str(k)):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = scrub_secrets(v)
        return cleaned
    if isinstance(value, list):
        return [scrub_secrets(item) for item in value]
    if isinstance(value, str):
        return _SENSITIVE_VAL_RE.sub("[REDACTED]", value)
    return value


def canonical_audit_payload(record: dict[str, Any]) -> str:
    """Return deterministic canonical JSON of an audit entry excluding signature fields."""
    payload = {k: v for k, v in record.items() if k not in {"hash", "hmac_sig"}}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(prev_hash: str, canonical_payload: str) -> str:
    """Compute SHA-256 chain hash over previous hash and canonical payload."""
    material = f"{prev_hash}|{canonical_payload}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def compute_entry_hmac(
    key: bytes,
    prev_hmac: str,
    entry_hash: str,
    canonical_payload: str,
) -> str:
    """Compute chained HMAC-SHA256 signature using the configured secret audit key."""
    material = f"{prev_hmac}|{entry_hash}|{canonical_payload}".encode("utf-8")
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def compute_head_hmac(key: bytes, seq: int, entry_hash: str, entry_hmac: str | None) -> str:
    """Compute HMAC over the anchored chain head metadata."""
    material = f"{seq}|{entry_hash}|{entry_hmac or ''}".encode("utf-8")
    return hmac.new(key, material, hashlib.sha256).hexdigest()


class AuditLogger:
    """Thread-safe append-only JSONL logger with hash/HMAC chaining and head anchoring."""

    def __init__(self, log_path: Path, hmac_key: bytes | None = None) -> None:
        self.log_path = log_path
        self.head_path = Path(f"{log_path}.head")
        self._hmac_key = hmac_key
        self._lock = threading.Lock()
        self._next_seq = 0
        self._prev_hash = GENESIS_HASH
        self._prev_hmac = GENESIS_HMAC
        self._resume_chain_state()

    def _resume_chain_state(self) -> None:
        """Resume sequence number and chain tip if appending to an existing log."""
        if not self.log_path.is_file():
            return
        lines = [line for line in self.log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not lines:
            return
        last = json.loads(lines[-1])
        self._next_seq = int(last["seq"]) + 1
        self._prev_hash = str(last["hash"])
        self._prev_hmac = str(last.get("hmac_sig") or GENESIS_HMAC)

    def record_tool_call(
        self,
        request: ToolCallRequest,
        decision: BrokerDecision,
        *,
        classification: str = "Unknown",
        approved: bool | None = None,
        executed: bool = False,
        is_error: bool = False,
    ) -> AuditEntry:
        """Append a tamper-evident audit entry for an intercepted tool call."""
        return self._append_entry(
            event_type="tool_call",
            run_id=request.run_id,
            agent=request.agent_id,
            tool=request.tool_name,
            decision=decision.action,
            reason=decision.explanation,
            args=scrub_secrets(request.arguments),
            resource=request.resource,
            action=request.action,
            classification=classification,
            signals=list(decision.triggered_signals),
            policy_ids=list(decision.policy_ids),
            trust_score=decision.trust_score,
            risk_score=decision.risk_score,
            remediation=decision.remediation,
            approved=approved,
            executed=executed,
            is_error=is_error,
        )

    def record(self, request: ToolCallRequest, decision: BrokerDecision) -> AuditEntry:
        """Compatibility helper for appending a tool-call decision."""
        return self.record_tool_call(request, decision)

    def record_policy_reload(self, policy_path: Path, version: str) -> AuditEntry:
        """Record a runtime policy reload event inside the same hash-chained log."""
        return self._append_entry(
            event_type="policy_reload",
            run_id="",
            agent="system",
            tool="policy_reload",
            decision=DecisionType.MONITOR,
            reason=f"Reloaded runtime policy file '{policy_path.name}' (version {version})",
            args={"policy_path": str(policy_path), "version": version},
            resource="policy.agents",
            action="reload",
            classification="Internal",
            signals=["runtime_policy_reload"],
            policy_ids=["POL-RELOAD"],
            trust_score=1.0,
            risk_score=0.0,
            remediation="",
            approved=None,
            executed=True,
            is_error=False,
        )

    def _append_entry(
        self,
        *,
        event_type: str,
        run_id: str,
        agent: str,
        tool: str,
        decision: DecisionType,
        reason: str,
        args: dict[str, Any],
        resource: str,
        action: str,
        classification: str,
        signals: list[str],
        policy_ids: list[str],
        trust_score: float,
        risk_score: float,
        remediation: str,
        approved: bool | None,
        executed: bool,
        is_error: bool,
    ) -> AuditEntry:
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            seq = self._next_seq
            prev_hash = self._prev_hash
            ts = datetime.now(UTC).isoformat()

            draft: dict[str, Any] = {
                "seq": seq,
                "ts": ts,
                "run_id": run_id,
                "agent": agent,
                "tool": tool,
                "decision": str(decision),
                "reason": reason,
                "event_type": event_type,
                "args": args,
                "resource": resource,
                "action": action,
                "classification": classification,
                "signals": signals,
                "policy_ids": policy_ids,
                "trust_score": trust_score,
                "risk_score": risk_score,
                "remediation": remediation,
                "approved": approved,
                "executed": executed,
                "is_error": is_error,
                "prev_hash": prev_hash,
            }
            canonical = canonical_audit_payload(draft)
            entry_hash = compute_entry_hash(prev_hash, canonical)
            hmac_sig: str | None = None
            if self._hmac_key is not None:
                hmac_sig = compute_entry_hmac(
                    self._hmac_key,
                    self._prev_hmac,
                    entry_hash,
                    canonical,
                )

            draft["hash"] = entry_hash
            draft["hmac_sig"] = hmac_sig
            entry = AuditEntry(**draft)

            line = json.dumps(entry.model_dump(mode="json"), separators=(",", ":"), ensure_ascii=False)
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()

            self._write_head_anchor(seq=seq, entry_hash=entry_hash, hmac_sig=hmac_sig)

            self._next_seq = seq + 1
            self._prev_hash = entry_hash
            if hmac_sig is not None:
                self._prev_hmac = hmac_sig
            return entry

    def _write_head_anchor(self, *, seq: int, entry_hash: str, hmac_sig: str | None) -> None:
        """Persist the latest chain head to <log_path>.head for truncation detection."""
        head: dict[str, Any] = {
            "seq": seq,
            "hash": entry_hash,
            "hmac_sig": hmac_sig,
        }
        if self._hmac_key is not None:
            head["head_hmac"] = compute_head_hmac(self._hmac_key, seq, entry_hash, hmac_sig)
        self.head_path.write_text(json.dumps(head, sort_keys=True), encoding="utf-8")
