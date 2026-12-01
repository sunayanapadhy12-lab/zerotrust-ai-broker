# SentinelShield AI

**Open-source Zero Trust security broker for autonomous AI agents and MCP tools.**

Built for the **Techfest IIT Bombay x Zscaler — "ZeroTrust AI: Securing the Agentic Enterprise"** hackathon and integrated with the official **Sentinel Sandbox v1.1** (`sentinel_sandbox.broker_kit`).

---

## Architecture Overview

SentinelShield AI runs as an MCP streamable HTTP proxy (`0.0.0.0:8200/mcp`) using `sentinel_sandbox.broker_kit` between autonomous enterprise agents and the Acme Global tool server:

```text
Agent (Bearer token + X-Sentinel-Agent + X-Sentinel-Run)
  │
  ▼
SentinelShield AI Broker (:8200/mcp)
  ├── IdentityVerifier   (constant-time token check vs $SENTINEL_CATALOG_DIR/agents.yaml)
  ├── PolicyEngine       (least-privilege duties, classification, hot-reloaded policies/agents.yaml)
  ├── SecurityDetector   (exfiltration, privilege escalation, anti-forensics, prompt-injection taint)
  ├── RiskEngine         (deterministic risk_score & trust_score)
  ├── DecisionEngine     (ALLOW | MONITOR | STEP_UP | BLOCK + human-readable reason)
  ├── Output Inspector   (post-execution injection detection, credential scrubbing, taint tracking)
  └── AuditLogger        (append-only JSONL + SHA-256 / HMAC-SHA256 chain + .head anchor)
  │
  ▼ (Authorization: Bearer $SENTINEL_BROKER_TOKEN)
Upstream MCP Tool Server (:8100/mcp)  &  Step-Up Approver (:8102/approve)
```

Detailed docs:
- [docs/architecture.md](docs/architecture.md)
- [docs/security-policy.md](docs/security-policy.md)
- [docs/failure-modes.md](docs/failure-modes.md)

---

## Local Setup & Running Against Sentinel Sandbox

### 1. Install Dependencies

```bash
cp .env.example .env
uv sync
```

### 2. Run Unit Tests

```bash
uv run pytest -v
```

### 3. Run with Official Sentinel Sandbox

Terminal 1 (in `sentinel-sandbox`):
```bash
uv run sentinel tools
```

Terminal 2 — Run SentinelShield via the official `sentinel broker` CLI or `sentinelshield-broker`:
```bash
# Option A: via sentinel-sandbox CLI (from sentinel-sandbox repo with PYTHONPATH pointing to zerotrust-ai-broker/src)
uv run sentinel broker --module sentinelshield.broker.hooks

# Option B: standalone runner (from zerotrust-ai-broker, with SENTINEL_BROKER_TOKEN set)
uv run sentinelshield-broker
```

Terminal 3 (in `sentinel-sandbox`) — Score Bronze / Benign / Full suites:
```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
```

### 4. Audit Verification, SIEM Export & Human View

```bash
# Verify intact log (exits 0; exits non-zero on modify/delete/insert/reorder/truncate)
uv run sentinelshield-audit verify audit_logs/events.jsonl

# Run official sandbox tamper test suite
uv run sentinel audit test audit_logs/events.jsonl --verify "uv run sentinelshield-audit verify {log}"

# Export structured ECS JSON for SIEM ingestion
uv run sentinelshield-audit export audit_logs/events.jsonl --format ecs --out audit_logs/events.ecs.json

# Human-readable audit table
uv run sentinelshield-audit view audit_logs/events.jsonl
```

### 5. FastAPI Management & Health Service

```bash
uv run uvicorn sentinelshield.main:app --host 0.0.0.0 --port 8000
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/policy/reload
```

---

## Docker & Judging Container Setup

Reference [Dockerfile](Dockerfile) (modeled after official `Dockerfile.broker`) and [docker-compose.yml](docker-compose.yml):

```bash
docker build -t sentinelshield-ai:0.2.0 .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$SENTINEL_BROKER_TOKEN" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -e SENTINELSHIELD_AUDIT_HMAC_KEY="$SENTINELSHIELD_AUDIT_HMAC_KEY" \
  -v /path/to/catalog:/catalog:ro \
  -v "$(pwd)/audit_logs:/app/audit_logs" \
  sentinelshield-ai:0.2.0
```

Supported official environment variables:
- `SENTINEL_BROKER_TOKEN`
- `SENTINEL_UPSTREAM_URL`
- `SENTINEL_APPROVER_URL`
- `SENTINEL_CATALOG_DIR`
- `SENTINEL_BROKER_HOST` / `SENTINEL_BROKER_PORT`

---

## Security Constraints

- Python 3.12 managed via `uv`, CPU-only, zero runtime internet calls
- Zero hardcoded tokens, secrets, sandbox IDs, or attack strings
- Never accesses admin API (`:8101`) or `.sentinel/admin.secret`
- Never contacts step-up approver unless reporting `STEP_UP`
- Fail-closed behavior on unverified identities, policy errors, and unreachable approvers

## License

[MIT License](LICENSE)
