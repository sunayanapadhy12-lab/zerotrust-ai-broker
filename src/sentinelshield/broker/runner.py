"""Standalone MCP broker runner built on the official sentinel_sandbox.broker_kit."""

import asyncio

from sentinel_sandbox.broker_kit import build_broker, serve_broker

from sentinelshield.broker.hooks import decide, inspect, on_error, record
from sentinelshield.config import (
    get_sentinel_approver_url,
    get_sentinel_broker_host,
    get_sentinel_broker_port,
    get_sentinel_upstream_url,
    resolve_broker_token,
)


def main() -> None:
    """Start the SentinelShield AI MCP broker using official environment variables."""
    upstream_url = get_sentinel_upstream_url()
    approver_url = get_sentinel_approver_url()
    host = get_sentinel_broker_host()
    port = get_sentinel_broker_port()
    broker_token = resolve_broker_token()

    server = build_broker(
        upstream_url=upstream_url,
        upstream_token=broker_token,
        decide=decide,
        inspect=inspect,
        approver_url=approver_url,
        on_error=on_error,
        record=record,
    )
    print(f"SentinelShield AI broker listening on http://{host}:{port}/mcp -> {upstream_url}", flush=True)
    asyncio.run(serve_broker(server, host=host, port=port))


if __name__ == "__main__":
    main()

