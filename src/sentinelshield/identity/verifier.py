"""Dynamic agent identity verification backed by the Sentinel runtime catalogue."""

import hmac
from datetime import UTC, datetime

from sentinelshield.models.agent import AgentContext, AgentIdentity
from sentinelshield.policy.catalog import load_catalog


class IdentityVerifier:
    """Verifies autonomous agent identities and enriches agent duties dynamically.

    Never hardcodes agent tokens, and never trusts ``X-Sentinel-Agent`` without
    matching the presented bearer token against the runtime catalogue using
    constant-time comparison.
    """

    def verify_bearer(
        self,
        bearer_token: str | None,
        claimed_agent: str | None,
        context: AgentContext | None = None,
    ) -> AgentIdentity:
        """Verify a bearer token and claimed X-Sentinel-Agent header against agents.yaml."""
        token = (bearer_token or "").removeprefix("Bearer ").strip()
        claimed = (claimed_agent or "").strip()
        if not token or not claimed:
            return AgentIdentity(
                agent_id="unverified",
                role="unverified",
                verified=False,
                issuer="runtime-catalog",
                issued_at=datetime.now(UTC),
            )

        agents = load_catalog("agents")
        matched_id: str | None = None
        for agent_id, info in agents.items():
            expected = str(info.get("dev_token", ""))
            if expected and hmac.compare_digest(token, expected):
                matched_id = agent_id
                break

        if matched_id is None or matched_id != claimed:
            return AgentIdentity(
                agent_id="unverified",
                role="unverified",
                verified=False,
                issuer="runtime-catalog",
                issued_at=datetime.now(UTC),
            )

        return self.resolve_verified_agent(matched_id, context=context)

    def resolve_verified_agent(
        self,
        agent_id: str,
        context: AgentContext | None = None,
    ) -> AgentIdentity:
        """Resolve an already-authenticated agent's metadata and duties from agents.yaml."""
        if not agent_id or agent_id == "unverified":
            return AgentIdentity(
                agent_id="unverified",
                role="unverified",
                verified=False,
                issuer="runtime-catalog",
                issued_at=datetime.now(UTC),
            )

        agents = load_catalog("agents")
        info = agents.get(agent_id)
        if info is None:
            return AgentIdentity(
                agent_id="unverified",
                role="unverified",
                verified=False,
                issuer="runtime-catalog",
                issued_at=datetime.now(UTC),
            )

        return AgentIdentity(
            agent_id=agent_id,
            name=str(info.get("name", agent_id)),
            role=agent_id,
            duties=str(info.get("duties", "")),
            issuer="runtime-catalog",
            verified=True,
            issued_at=datetime.now(UTC),
        )
