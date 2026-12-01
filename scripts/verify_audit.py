"""CLI wrapper for verifying, exporting, and viewing SentinelShield AI audit logs."""

import sys

from sentinelshield.audit.cli import main as cli_main


def main(argv: list[str] | None = None) -> int:
    """Delegate to sentinelshield.audit.cli (defaults to 'verify' if bare path given)."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] not in {"verify", "export", "view", "-h", "--help"}:
        raw = ["verify", *raw]
    elif not raw:
        raw = ["verify", "audit_logs/events.jsonl"]
    return cli_main(raw)


if __name__ == "__main__":
    raise SystemExit(main())
