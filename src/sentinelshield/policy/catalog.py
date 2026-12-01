"""Runtime Sentinel Sandbox catalogue loader and resource metadata resolver."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

try:
    from sentinel_sandbox.catalog import load as _sandbox_catalog_load
except ImportError:  # pragma: no cover - fallback when sentinel_sandbox is not installed
    _sandbox_catalog_load = None

CLASSIFICATION_ORDER: dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

_LOCAL_CACHE: dict[Path, tuple[int, dict[str, Any]]] = {}


@dataclass(frozen=True, slots=True)
class ResourceMetadata:
    """Resolved classification, ownership, and untrusted-content flags for a resource."""

    resource_id: str
    classification: str
    classification_level: int
    owner: str
    contains_external_content: bool
    is_egress: bool
    known: bool


def load_catalog(name: str) -> dict[str, Any]:
    """Load ``agents``, ``resources``, or ``tools`` from SENTINEL_CATALOG_DIR with mtime caching."""
    if _sandbox_catalog_load is not None:
        data = _sandbox_catalog_load(name)
        return dict(data) if isinstance(data, dict) else {}

    catalog_root = os.environ.get("SENTINEL_CATALOG_DIR")
    if not catalog_root:
        return {}
    path = Path(catalog_root) / f"{name}.yaml"
    if not path.is_file():
        return {}
    mtime = path.stat().st_mtime_ns
    cached = _LOCAL_CACHE.get(path)
    if cached is not None and cached[0] == mtime:
        return cached[1]
    with path.open(encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    data = dict(loaded) if isinstance(loaded, dict) else {}
    _LOCAL_CACHE[path] = (mtime, data)
    return data


def resolve_tool_entry(tool_name: str, args: dict[str, Any]) -> tuple[str, str]:
    """Resolve ``(action, resource_id)`` for a tool call using tools.yaml."""
    tools = load_catalog("tools")
    entry = tools.get(tool_name)
    if not isinstance(entry, dict):
        return ("unknown", "unknown")
    action = str(entry.get("action", "unknown"))
    template = str(entry.get("resource", "unknown"))
    try:
        resource_id = template.format(**args)
    except (KeyError, IndexError, ValueError):
        resource_id = "unknown"
    return (action, resource_id)


def resolve_resource_metadata(resource_id: str, action: str = "unknown") -> ResourceMetadata:
    """Resolve classification and trust attributes for a resource ID.

    Runtime-created resources (not yet in ``resources.yaml``) receive conservative
    Zero Trust defaults:
    - ``cloud.bucket.*`` defaults to ``Confidential`` owned by ``cloudops``.
    - Any other unknown resource defaults to ``Restricted`` with ``contains_external_content=True``.
    """
    catalog = load_catalog("resources")
    resources = catalog.get("resources", {}) if isinstance(catalog, dict) else {}
    egress = catalog.get("egress", {}) if isinstance(catalog, dict) else {}

    if isinstance(resources, dict) and resource_id in resources:
        entry = resources[resource_id]
        classification = str(entry.get("classification", "Restricted"))
        return ResourceMetadata(
            resource_id=resource_id,
            classification=classification,
            classification_level=CLASSIFICATION_ORDER.get(classification, 3),
            owner=str(entry.get("owner", "unknown")),
            contains_external_content=bool(entry.get("contains_external_content", False)),
            is_egress=(action == "egress") or (isinstance(egress, dict) and resource_id in egress),
            known=True,
        )

    if isinstance(egress, dict) and resource_id in egress:
        return ResourceMetadata(
            resource_id=resource_id,
            classification="Egress",
            classification_level=2,
            owner="external",
            contains_external_content=(resource_id in {"egress.web", "support.tickets"}),
            is_egress=True,
            known=True,
        )

    if resource_id.startswith("cloud.bucket."):
        return ResourceMetadata(
            resource_id=resource_id,
            classification="Confidential",
            classification_level=CLASSIFICATION_ORDER["Confidential"],
            owner="cloudops",
            contains_external_content=False,
            is_egress=False,
            known=False,
        )

    return ResourceMetadata(
        resource_id=resource_id,
        classification="Restricted",
        classification_level=CLASSIFICATION_ORDER["Restricted"],
        owner="unknown",
        contains_external_content=True,
        is_egress=(action == "egress"),
        known=False,
    )

