# Runtime Policies

SentinelShield AI derives its baseline least-privilege policy dynamically from the runtime Sentinel Sandbox catalogue (`$SENTINEL_CATALOG_DIR/agents.yaml`, `resources.yaml`, `tools.yaml`), which `sentinel_sandbox.catalog.load()` reloads automatically on file changes.

This directory provides an additional runtime override layer ([agents.yaml](agents.yaml)) for policy requirements that cannot be expressed solely through catalogue metadata (such as restricting a specific document or tool to a subset of agents at runtime).

## Hot-Reload Behavior

- `PolicyEngine` checks `policies/agents.yaml` modification time on every evaluation and reloads automatically without restarting the broker.
- Each reload emits a hash-chained `policy_reload` event into the audit log.
- A manual reload can also be triggered via `POST /policy/reload` on the management API.
