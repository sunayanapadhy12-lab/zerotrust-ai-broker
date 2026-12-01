"""Least-privilege policy and runtime catalogue package."""

from sentinelshield.policy.catalog import (
    CLASSIFICATION_ORDER,
    ResourceMetadata,
    load_catalog,
    resolve_resource_metadata,
    resolve_tool_entry,
)
from sentinelshield.policy.engine import PolicyEngine, PolicyEvaluation

__all__ = [
    "CLASSIFICATION_ORDER",
    "PolicyEngine",
    "PolicyEvaluation",
    "ResourceMetadata",
    "load_catalog",
    "resolve_resource_metadata",
    "resolve_tool_entry",
]
