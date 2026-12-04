# CPU-only, offline-ready runtime container modeled after official Sentinel Sandbox Dockerfile.broker
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

# Create non-root user and writable audit directory
RUN groupadd --system sentinel \
    && useradd --system --gid sentinel --create-home sentinel \
    && mkdir -p /app/audit_logs /app/policies \
    && chown -R sentinel:sentinel /app

# Bake Python dependencies into /app/.venv during build (no runtime internet access)
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY vendor/sentinel-sandbox ./vendor/sentinel-sandbox
COPY src ./src
COPY policies ./policies
COPY scripts ./scripts

RUN uv sync --frozen --no-dev \
    && chown -R sentinel:sentinel /app

USER sentinel

# Official Sentinel Sandbox runtime variables (tokens & catalog injected at runtime)
ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SENTINELSHIELD_OFFLINE_MODE=true \
    SENTINELSHIELD_POLICY_PATH=/app/policies/agents.yaml \
    SENTINELSHIELD_AUDIT_LOG_PATH=/app/audit_logs/events.jsonl

EXPOSE 8200

CMD ["sh", "-c", "exec uv run --no-sync --offline sentinelshield-broker"]
