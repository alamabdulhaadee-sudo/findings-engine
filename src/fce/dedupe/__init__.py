"""Deterministic deduplication (Phase 1): findings -> issues.

Tier 1 collapses exact re-reports; Tier 2 collapses cross-source duplicates via a
per-finding-type fingerprint. Semantic Tier 3 is Phase 4.
"""

from fce.dedupe.issue_builder import build_issue
from fce.dedupe.pipeline import DedupResult, run_dedup
from fce.dedupe.report import render_dedup_report
from fce.dedupe.tier1_exact import tier1_clusters, tier1_representatives
from fce.dedupe.tier2_fingerprint import fingerprint

__all__ = [
    "DedupResult",
    "build_issue",
    "fingerprint",
    "render_dedup_report",
    "run_dedup",
    "tier1_clusters",
    "tier1_representatives",
]
