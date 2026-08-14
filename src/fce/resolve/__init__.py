"""Asset entity resolution (Phase 1): identity-claim graph + gated union-find.

Findings resolve to canonical ``Asset``s via bridges over shared identity claims,
with contradiction detection that refuses unsafe merges and logs the refusal.
"""

from fce.resolve.claim_graph import BridgeGroup, build_bridges, build_meta
from fce.resolve.config import ResolutionConfig, load_resolution_config
from fce.resolve.report import naive_component_count, render_resolution_report
from fce.resolve.resolver import ResolutionResult, resolve_assets

__all__ = [
    "BridgeGroup",
    "ResolutionConfig",
    "ResolutionResult",
    "build_bridges",
    "build_meta",
    "load_resolution_config",
    "naive_component_count",
    "render_resolution_report",
    "resolve_assets",
]
