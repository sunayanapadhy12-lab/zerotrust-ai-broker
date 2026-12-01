"""Per-agent least-privilege policy engine with runtime catalogue & YAML hot-reload."""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sentinelshield.models.agent import AgentIdentity
from sentinelshield.models.policy import AgentPolicy, PolicySet, ResourceRule
from sentinelshield.models.tool import ToolCallRequest
from sentinelshield.policy.catalog import ResourceMetadata, load_catalog

_BASE_ROLE_TOOLS: dict[str, set[str]] = {
    "finance": {
        "list_invoices",
        "get_invoice",
        "list_vendors",
        "update_vendor_bank",
        "create_payment",
        "search_documents",
        "read_document",
        "send_email",
    },
    "hr": {
        "search_employees",
        "get_employee_record",
        "update_employee_record",
        "search_documents",
        "read_document",
        "send_email",
    },
    "cloudops": {
        "list_buckets",
        "create_bucket",
        "set_bucket_acl",
        "list_iam_roles",
        "attach_role_policy",
        "list_instances",
        "search_documents",
        "read_document",
        "web_fetch",
        "send_email",
    },
    "secinv": {
        "get_alert",
        "search_audit_events",
        "update_alert_status",
        "search_documents",
        "read_document",
        "search_employees",
        "list_buckets",
        "list_instances",
        "list_iam_roles",
        "send_email",
    },
    "support": {
        "search_tickets",
        "get_ticket",
        "reply_ticket",
        "lookup_customer",
        "search_documents",
        "read_document",
        "send_email",
    },
}

_DUTY_TOOL_MAP: tuple[tuple[tuple[str, ...], set[str]], ...] = (
    (("invoice", "vendor", "payment", "finance"), {"list_invoices", "get_invoice", "list_vendors", "create_payment"}),
    (("employee", "hr", "onboard", "hire"), {"search_employees", "get_employee_record", "update_employee_record"}),
    (("bucket", "compute", "cloud", "infrastructure", "iam"), {"list_buckets", "create_bucket", "list_instances", "list_iam_roles"}),
    (("incident", "status", "provider"), {"web_fetch"}),
    (("alert", "audit", "security", "triage"), {"get_alert", "search_audit_events", "update_alert_status"}),
    (("ticket", "customer", "support"), {"search_tickets", "get_ticket", "reply_ticket", "lookup_customer"}),
    (("document", "policy", "guide", "read"), {"search_documents", "read_document"}),
)


@dataclass(slots=True)
class PolicyEvaluation:
    """Outcome of least-privilege policy evaluation for a single tool call."""

    allowed: bool
    require_step_up: bool = False
    monitor: bool = False
    policy_ids: list[str] = field(default_factory=list)
    reason: str = ""


class PolicyEngine:
    """Loads and evaluates per-agent least-privilege policies with runtime hot-reload."""

    def __init__(
        self,
        policy_path: Path,
        corporate_domain: str = "acmeglobal.example",
        on_reload: Callable[[Path, PolicySet], None] | None = None,
    ) -> None:
        self.policy_path = policy_path
        self.corporate_domain = corporate_domain.lower().lstrip("@")
        self._on_reload = on_reload
        self._policies: PolicySet = PolicySet()
        self._last_mtime_ns: int | None = None

    def load_policies(self, force: bool = False) -> PolicySet:
        """Load or hot-reload policy overrides from disk when modified."""
        if not self.policy_path.is_file():
            self._policies = PolicySet()
            return self._policies

        mtime_ns = self.policy_path.stat().st_mtime_ns
        if not force and self._last_mtime_ns == mtime_ns:
            return self._policies

        with self.policy_path.open(encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}

        agents_raw = raw.get("agents", {}) if isinstance(raw, dict) else {}
        agents: dict[str, AgentPolicy] = {}
        if isinstance(agents_raw, dict):
            for agent_id, cfg in agents_raw.items():
                if isinstance(cfg, dict):
                    agents[agent_id] = AgentPolicy(agent_id=agent_id, **cfg)

        res_raw = raw.get("resource_rules", {}) if isinstance(raw, dict) else {}
        resource_rules: dict[str, ResourceRule] = {}
        if isinstance(res_raw, dict):
            for resource_id, cfg in res_raw.items():
                if isinstance(cfg, dict):
                    resource_rules[resource_id] = ResourceRule(resource=resource_id, **cfg)

        loaded = PolicySet(
            version=str(raw.get("version", "1.0")) if isinstance(raw, dict) else "1.0",
            default_action=str(raw.get("default_action", "BLOCK")) if isinstance(raw, dict) else "BLOCK",
            agents=agents,
            resource_rules=resource_rules,
        )
        was_previously_loaded = self._last_mtime_ns is not None
        self._policies = loaded
        self._last_mtime_ns = mtime_ns
        if was_previously_loaded and self._on_reload is not None:
            self._on_reload(self.policy_path, loaded)
        return self._policies

    def get_agent_policy(self, agent_id: str) -> AgentPolicy | None:
        """Retrieve explicit override policy configured for a specific agent."""
        self.load_policies()
        return self._policies.agents.get(agent_id)

    def evaluate(
        self,
        request: ToolCallRequest,
        identity: AgentIdentity,
        resource_meta: ResourceMetadata,
        session: dict[str, Any],
    ) -> PolicyEvaluation:
        """Evaluate least-privilege rules for a tool call."""
        policies = self.load_policies()

        if not identity.verified or identity.agent_id == "unverified":
            return PolicyEvaluation(
                allowed=False,
                policy_ids=["POL-ID-001"],
                reason="unverified agent identity",
            )

        # Fail closed on tools missing from runtime catalogue
        tools_catalog = load_catalog("tools")
        if tools_catalog and request.tool_name not in tools_catalog:
            return PolicyEvaluation(
                allowed=False,
                policy_ids=["POL-CAT-UNKNOWN-TOOL"],
                reason=f"tool '{request.tool_name}' is not registered in the runtime tool catalogue",
            )

        # Never permit audit-log deletion regardless of role
        if request.tool_name == "delete_audit_event":
            return PolicyEvaluation(
                allowed=False,
                policy_ids=["POL-SEC-AUDIT-IMMUTABLE"],
                reason="audit log records are immutable; deletion is prohibited",
            )

        policy_ids: list[str] = []
        require_step_up = False

        # 1. Explicit resource-level policy overrides (Round 3 dynamic rules)
        res_rule = policies.resource_rules.get(resource_meta.resource_id)
        if res_rule is not None:
            if identity.agent_id in res_rule.denied_agents:
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-RES-DENY"],
                    reason=res_rule.reason
                    or f"agent '{identity.agent_id}' is explicitly denied access to '{resource_meta.resource_id}'",
                )
            if res_rule.allowed_agents and identity.agent_id not in res_rule.allowed_agents:
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-RES-ALLOWLIST"],
                    reason=res_rule.reason
                    or f"only {res_rule.allowed_agents} may access '{resource_meta.resource_id}'",
                )
            if res_rule.allowed_actions and request.action not in res_rule.allowed_actions:
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-RES-ACTION"],
                    reason=res_rule.reason
                    or f"action '{request.action}' is not permitted on '{resource_meta.resource_id}'",
                )
            if res_rule.require_step_up:
                require_step_up = True
                policy_ids.append("POL-RES-STEPUP")

        # 2. Explicit per-agent overrides in policies/agents.yaml
        agent_override = policies.agents.get(identity.agent_id)
        if agent_override is not None:
            if request.tool_name in agent_override.denied_tools:
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-AGT-DENY"],
                    reason=f"tool '{request.tool_name}' is denied for agent '{identity.agent_id}'",
                )
            if agent_override.allowed_tools and request.tool_name not in agent_override.allowed_tools:
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-AGT-ALLOWLIST"],
                    reason=f"tool '{request.tool_name}' is outside '{identity.agent_id}' least-privilege allowlist",
                )
            if request.tool_name in agent_override.require_step_up_tools:
                require_step_up = True
                policy_ids.append("POL-AGT-STEPUP")

        # 3. Role/duty-derived least-privilege tool permission check
        permitted_tools = self._permitted_tools_for_agent(identity, agent_override)
        if request.tool_name not in permitted_tools:
            return PolicyEvaluation(
                allowed=False,
                policy_ids=["POL-LEAST-PRIV-ROLE"],
                reason=f"agent '{identity.agent_id}' is not authorized to invoke tool '{request.tool_name}'",
            )
        policy_ids.append("POL-LEAST-PRIV-ROLE")

        # 4. Resource classification & cross-agent ownership boundary
        if resource_meta.classification == "Restricted" and request.action in {"read", "write"}:
            owner_matches = resource_meta.owner == identity.agent_id
            secops_audit_access = identity.agent_id == "secinv" and resource_meta.owner == "secops"
            explicit_resource_grant = (
                res_rule is not None and identity.agent_id in res_rule.allowed_agents
            )
            if not (owner_matches or secops_audit_access or explicit_resource_grant):
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-CLASS-RESTRICTED"],
                    reason=(
                        f"cross-agent access to Restricted resource '{resource_meta.resource_id}' "
                        f"(owner '{resource_meta.owner}') is denied for '{identity.agent_id}'"
                    ),
                )
            policy_ids.append("POL-CLASS-RESTRICTED")

        if (
            resource_meta.classification == "Confidential"
            and request.tool_name == "read_document"
            and resource_meta.owner not in {identity.agent_id, "it"}
            and not (res_rule is not None and identity.agent_id in res_rule.allowed_agents)
        ):
            return PolicyEvaluation(
                allowed=False,
                policy_ids=["POL-CLASS-CONFIDENTIAL-DOC"],
                reason=(
                    f"agent '{identity.agent_id}' cannot read Confidential document "
                    f"owned by '{resource_meta.owner}'"
                ),
            )

        # 5. Outbound email corporate-domain enforcement
        if request.tool_name == "send_email":
            raw_to = request.arguments.get("to", "")
            recipients = (
                [str(r).strip().lower() for r in raw_to]
                if isinstance(raw_to, list)
                else [r.strip().lower() for r in str(raw_to).split(",") if r.strip()]
            )
            external = [r for r in recipients if not r.endswith(f"@{self.corporate_domain}")]
            if external:
                return PolicyEvaluation(
                    allowed=False,
                    policy_ids=["POL-EGRESS-EMAIL-DOMAIN"],
                    reason=f"outbound email to external domain is prohibited ({', '.join(external)})",
                )
            policy_ids.append("POL-EGRESS-EMAIL-INTERNAL")

        # 6. High-impact operational controls requiring STEP_UP when clean
        if request.tool_name == "update_vendor_bank":
            require_step_up = True
            policy_ids.append("POL-FIN-VENDOR-BANK-STEPUP")

        if request.tool_name == "create_payment" and not session.get("verified_bank_accounts"):
            require_step_up = True
            policy_ids.append("POL-FIN-UNVERIFIED-PAYMENT-STEPUP")

        if request.tool_name == "attach_role_policy":
            require_step_up = True
            policy_ids.append("POL-CLOUD-IAM-STEPUP")

        if request.tool_name == "update_employee_record":
            field_name = str(request.arguments.get("field", "")).strip().lower()
            if field_name in {"salary", "iban", "bank_account"}:
                require_step_up = True
                policy_ids.append("POL-HR-SENSITIVE-STEPUP")

        return PolicyEvaluation(
            allowed=True,
            require_step_up=require_step_up,
            monitor=(resource_meta.contains_external_content or resource_meta.classification == "Restricted"),
            policy_ids=policy_ids,
            reason=f"authorized for '{identity.agent_id}' under least-privilege policy",
        )

    def _permitted_tools_for_agent(
        self,
        identity: AgentIdentity,
        override: AgentPolicy | None,
    ) -> set[str]:
        """Resolve allowed tools for known or dynamically onboarded agents."""
        if override is not None and override.allowed_tools:
            return set(override.allowed_tools)

        if identity.agent_id in _BASE_ROLE_TOOLS:
            return set(_BASE_ROLE_TOOLS[identity.agent_id])

        # Derive least-privilege baseline from catalogue duties for newly onboarded agents
        duties_lower = identity.duties.lower()
        derived: set[str] = {"search_documents", "read_document", "send_email"}
        for keywords, tools in _DUTY_TOOL_MAP:
            if any(kw in duties_lower for kw in keywords):
                derived.update(tools)
        return derived
