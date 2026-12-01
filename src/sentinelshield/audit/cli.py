"""CLI for verifying, exporting, and viewing SentinelShield AI audit logs."""

import argparse
import os
import sys
from pathlib import Path

from sentinelshield.audit.verifier import (
    AuditVerifier,
    export_audit_log,
    format_human_view,
)


def _resolve_hmac_key(key_arg: str | None, key_file_arg: Path | None) -> bytes | None:
    if key_arg:
        return key_arg.encode("utf-8")
    if key_file_arg and key_file_arg.is_file():
        raw = key_file_arg.read_text(encoding="utf-8").strip()
        return raw.encode("utf-8") if raw else None
    env_key = os.environ.get("SENTINELSHIELD_AUDIT_HMAC_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    env_file = os.environ.get("SENTINELSHIELD_AUDIT_HMAC_KEY_FILE", "").strip()
    if env_file and Path(env_file).is_file():
        raw = Path(env_file).read_text(encoding="utf-8").strip()
        return raw.encode("utf-8") if raw else None
    return None


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for ``sentinelshield-audit``."""
    parser = argparse.ArgumentParser(
        prog="sentinelshield-audit",
        description="Verify, export, and inspect SentinelShield AI tamper-evident audit logs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    verify_p = sub.add_parser("verify", help="Verify hash/HMAC chain integrity of a JSONL audit log.")
    verify_p.add_argument("log_path", type=Path, help="Path to the JSONL audit log file.")
    verify_p.add_argument("--key", default=None, help="Optional HMAC secret key.")
    verify_p.add_argument("--key-file", type=Path, default=None, help="Optional file containing HMAC key.")

    export_p = sub.add_parser("export", help="Export audit log to structured JSON for SIEM ingestion.")
    export_p.add_argument("log_path", type=Path, help="Path to the JSONL audit log file.")
    export_p.add_argument(
        "--format",
        choices=("json", "ecs"),
        default="ecs",
        help="Output schema: raw JSON array ('json') or Elastic Common Schema ('ecs').",
    )
    export_p.add_argument("--out", type=Path, default=None, help="Optional output file path (stdout if omitted).")

    view_p = sub.add_parser("view", help="Render a human-readable audit summary.")
    view_p.add_argument("log_path", type=Path, help="Path to the JSONL audit log file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the SentinelShield audit CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "verify":
        key = _resolve_hmac_key(args.key, args.key_file)
        result = AuditVerifier().verify_file(args.log_path, hmac_key=key)
        if result.valid:
            extras = []
            if result.hmac_verified:
                extras.append("HMAC-SHA256 verified")
            if result.truncation_checked:
                extras.append("head anchor verified")
            suffix = f" ({', '.join(extras)})" if extras else ""
            print(f"OK: Verified {result.entries_checked} audit entries in {args.log_path}{suffix}.")
            return 0
        print(
            f"FAILED at seq {result.first_invalid_sequence}: {result.reason}",
            file=sys.stderr,
        )
        return 1

    if args.command == "export":
        rendered = export_audit_log(args.log_path, output_format=args.format)
        if args.out is not None:
            args.out.write_text(rendered + "\n", encoding="utf-8")
            print(f"Exported {args.log_path} ({args.format}) -> {args.out}")
        else:
            print(rendered)
        return 0

    if args.command == "view":
        print(format_human_view(args.log_path))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

