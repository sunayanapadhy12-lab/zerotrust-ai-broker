# SentinelShield AI Architecture (Phase 2)

## Overview

SentinelShield AI is an open-source Zero Trust security broker built on top of the official `sentinel_sandbox.broker_kit` MCP streamable HTTP proxy. It intercepts every tool invocation between autonomous enterprise agents and the upstream Acme Global MCP tool server, enforcing dynamic identity verification, least-privilege policies, threat detection, risk/trust scoring, four-state decisions, post-execution output inspection, and tamper-evident audit logging.

## Request & Response Flow

```text
Autonomous Agent (MCP Streamable HTTP)
  │  Authorization: Bearer <agent_token>
  │  X-Sentinel-Agent: <agent_id>
  │  X-Sentinel-Run: <run_id>
  ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    sentinel_sandbox.broker_kit                          │
│                                                                         │
│  1. Identity Check  ──► Constant-time token match vs $SENTINEL_CATALOG  │
│                         X-Sentinel-Agent must match token owner         │
│  2. decide(call)    ──► sentinelshield.broker.hooks.decide()            │
│       ├─ IdentityVerifier   (agents.yaml duties & role enrichment)      │
│       ├─ PolicyEngine       (catalogue + hot-reloaded agents.yaml)      │
│       ├─ SecurityDetector   (exfil, privilege escalation, taint, abuse) │
│       ├─ RiskEngine         (normalized risk_score & trust_score)      │
│       └─ DecisionEngine     (ALLOW | MONITOR | STEP_UP | BLOCK + reason)│
│  3. STEP_UP Gate    ──► $SENTINEL_APPROVER_URL (only when STEP_UP)      │
│                         Denied or unreachable => fails closed (BLOCK)   │
│  4. Upstream Proxy  ──► Authorization: Bearer $SENTINEL_BROKER_TOKEN    │
│                         _meta["sentinel/agent"] = <verified agent_id>   │
│  5. inspect(call, output) ──► Prompt-injection scan, secret redaction,  │
│                               taint & sensitive-artifact session state  │
│  6. record(call, event)   ──► AuditLogger (append-only JSONL + HMAC-    │
│                               SHA256 hash chain + .head anchor)         │
└─────────────────────────────────────────────────────────────────────────┘
  │  Result + _meta["sentinel/decision"] + _meta["sentinel/reason"]
  ▼
Autonomous Agent
```

## Module Responsibilities

| Module | Responsibility |
|---|---|
| `sentinelshield.broker.hooks` | Official `broker_kit` hooks (`decide`, `inspect`, `on_error`, `record`). |
| `sentinelshield.broker.runner` | Standalone MCP server entrypoint reading `SENTINEL_*` env vars. |
| `sentinelshield.broker.proxy` | `MCPBrokerProxy` coordinating the end-to-end Zero Trust pipeline. |
| `sentinelshield.identity.verifier` | Constant-time bearer verification against `$SENTINEL_CATALOG_DIR/agents.yaml`. |
| `sentinelshield.policy.catalog` | Runtime mtime-cached loader for `agents.yaml`, `resources.yaml`, `tools.yaml`. |
| `sentinelshield.policy.engine` | Least-privilege evaluator with dynamic duty derivation and `policies/agents.yaml` hot-reload. |
| `sentinelshield.detection.detector` | Pre-call threat analyzer and post-call output inspector (CPU-only, offline). |
| `sentinelshield.risk.engine` | Deterministic risk (`0.0–1.0`) and trust (`1.0 - risk`) scoring. |
| `sentinelshield.decisions.engine` | Four-state decision (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`) + plain-language rationale. |
| `sentinelshield.audit.logger` | Thread-safe append-only JSONL writer with SHA-256 + optional HMAC-SHA256 chaining and secret scrubbing. |
| `sentinelshield.audit.verifier` | Integrity verifier (`modify`, `delete`, `insert`, `reorder`, `truncate`), ECS/JSON exporter, and human view. |
| `sentinelshield.main` | FastAPI management plane (`GET /health`, `POST /policy/reload`) — standalone host-local process on `:8000`. |

> **Deployment Runtime Note:** Port `:8200` is the Dockerized judge-facing MCP broker (`sentinelshield-broker`, launched by [Dockerfile](../Dockerfile)). Port `:8000` (`sentinelshield.main`) is a separate host-local FastAPI management/health process and is **not** started by the broker container.

## Runtime Policy & Catalogue Updates

1. **Catalogue reloads**: `sentinel_sandbox.catalog.load()` and `sentinelshield.policy.catalog.load_catalog()` re-read `agents.yaml`, `resources.yaml`, and `tools.yaml` automatically whenever file `mtime` changes—supporting rotated tokens, new agent onboarding, and resource reclassifications without restarts.
2. **Written policy overrides**: `policies/agents.yaml` is also hot-reloaded on `mtime` change inside the `:8200` broker (or via `POST /policy/reload` when running the separate `:8000` FastAPI process locally), logging a `policy_reload` event into the hash-chained audit trail.
