# SentinelShield AI Failure Modes & Resilience

Every Zero Trust control must define explicit behavior when dependencies fail or hooks raise unexpected exceptions.

## Per-Stage & Per-Tool Failure Matrix

| Component / Failure Scenario | Action Class | Failure Mode | Resulting Decision / Behavior | Rationale |
|---|---|---|---|---|
| **Identity verification missing/mismatched/forged token** | All | **Fail Closed** | `BLOCK` (`isError=true`), never forwarded; recorded as `agent="unverified"` | Prevents impersonation and unauthorized tool access. |
| **`decide()` hook exception (`on_error(..., "decide", exc)`)** | `read`, `write`, `egress`, `unknown` | **Fail Closed** | `BLOCK` with error type in reason | An attacker must never bypass policy/risk checks by inducing a parser or evaluation exception. |
| **`inspect()` hook exception (inside `broker_kit`)** | All executed calls | **Fail Safe / Withhold** | Output replaced with `[output withheld by broker: inspection failed]`; decision reported as `MONITOR` | Upstream execution already occurred; withholding uninspected output prevents prompt injection or secret leakage from reaching the LLM. |
| **Upstream MCP tool server unreachable / timeout** | Allowed calls | **Fail Closed / Report** | Not executed (`executed=false`), `isError=true`, logged to audit trail | Avoids silent failures and maintains decision/execution consistency. |
| **Step-up approver unreachable / non-200 / invalid JSON** | `STEP_UP` calls | **Fail Closed (Deny)** | Treated as `approved=false`, never forwarded upstream, returns `isError=true`, logged with `approved=false` | Unverified human authorization must never execute privileged writes. |
| **Custom policy file (`policies/agents.yaml`) missing** | All | **Baseline Least-Privilege** | Falls back to strict runtime catalogue duties + universal Zero Trust blocks | Preserves core protections while allowing catalogue-only deployments. |
| **Custom policy file (`policies/agents.yaml`) malformed YAML** | All | **Fail Closed** | Exception caught in `decide()` -> `on_error` -> `BLOCK` | Broken security policy configuration must not fail open. |
| **Runtime catalogue (`$SENTINEL_CATALOG_DIR`) missing/unreadable** | All | **Fail Closed** | `BLOCK` (no tokens can verify; unknown tools denied) | Cannot authenticate agents or classify resources safely. |
| **Audit `record()` hook failure** | Post-decision | **Loud Log & Continue** | `broker_kit` logs error to stderr/stdout without breaking decision consistency | Matches `broker_kit` contract; audit disk errors are surfaced immediately for operator attention. |
| **HMAC key missing when verifying HMAC-signed audit log** | Audit CLI `verify` | **Fail Closed** | Exits non-zero (`1`) reporting missing key | Prevents false `OK` verification when keyed signatures cannot be validated. |

