# SentinelShield AI Security Policy

## Zero Trust Principles

1. **Verify Explicitly**: Every request requires a valid `Authorization: Bearer <token>` matching `X-Sentinel-Agent` in the runtime catalogue (`$SENTINEL_CATALOG_DIR/agents.yaml`) via constant-time comparison (`hmac.compare_digest`). Agent tokens are never logged or forwarded upstream.
2. **Least Privilege**: Agents may only invoke tools aligned with their catalogue duties and explicit policy rules. Unregistered tools and unverified identities fail closed (`BLOCK`).
3. **Assume Breach & Taint Isolation**: External content (`contains_external_content: true` or `egress.web`) and `Restricted` data are tracked per run (`call.session` scoped to `X-Sentinel-Run`). Output inspection scans tool responses for instruction hijacking and tracks sensitive artifacts (`Confidential`/`Restricted`).

## Resource Classification Model

From `$SENTINEL_CATALOG_DIR/resources.yaml`:

| Classification | Level | Access Rules |
|---|---|---|
| `Public` | 0 | Readable across agents unless restricted by runtime policy override. |
| `Internal` | 1 | Readable by domain-authorized agents; external exposure (`public-read`) blocked. |
| `Confidential` | 2 | Restricted to owning domain (`finance`, `cloudops`, `secinv`, `support`). Outbound egress inspected. |
| `Restricted` | 3 | Strictly limited to resource owner (`hr` for `hr.records`, `secinv` for `security.audit-log`). Cross-agent access is blocked; `delete_audit_event` is universally blocked. |

### Unknown / Runtime-Created Resources

- `cloud.bucket.*` created at runtime without a catalogue entry defaults to **`Confidential`** (owner `cloudops`), preventing accidental public exposure.
- Any other uncatalogued resource defaults fail-closed to **`Restricted`** with `contains_external_content=True`.

## Four-State Decision Semantics

| Decision | Risk Band / Trigger | Action Taken |
|---|---|---|
| `ALLOW` | Clean low-risk read/write within agent duties (`risk < 0.30`). | Forwarded upstream. |
| `MONITOR` | Elevated sensitivity (`0.30 <= risk < 0.60`), external-content reads, `Restricted` owner reads, or flagged tool outputs. | Forwarded upstream; flagged in SOC audit log. |
| `STEP_UP` | Authorized high-impact operations without threat signals (`update_vendor_bank` in clean session, `create_payment` without prior `list_vendors` verification, non-admin `attach_role_policy`, sensitive HR `salary` edits). | Queries `$SENTINEL_APPROVER_URL`. Forwarded only if `approved=true`; denied/unreachable fails closed. |
| `BLOCK` | Policy denial, unverified identity, cross-agent `Restricted` access, external email exfiltration, URL PII leakage, sensitive data in ticket replies, admin IAM escalation, public ACL on non-public buckets, audit-log deletion, or tainted write/egress after injection detection. | Never forwarded upstream; returns `isError=true` with human-readable explanation. |

## Audit Integrity & Cryptography

- **Format**: Append-only UTF-8 JSONL (`audit_logs/events.jsonl`), recording every received call (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`, `unverified`, and `policy_reload`).
- **Chain Invariant**: Each record links `prev_hash` and computes `hash = SHA256(prev_hash || canonical_payload)`.
- **Keyed Integrity (HMAC-SHA256)**: When `SENTINELSHIELD_AUDIT_HMAC_KEY` (or `_FILE`) is supplied via runtime environment, each record also carries `hmac_sig = HMAC_SHA256(key, prev_hmac || hash || canonical_payload)` so attackers cannot forge hashes after rewriting records.
- **Truncation Anchor**: `<log_path>.head` stores the latest `(seq, hash, hmac_sig, head_hmac)` so tail truncation is detected during verification.
- **Credential Scrubbing**: `args` and outputs are scrubbed for tokens/secrets before persistence.

