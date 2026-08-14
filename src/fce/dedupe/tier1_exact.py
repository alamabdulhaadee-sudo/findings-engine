"""Tier 1 — exact deduplication.

Key: ``(source, source_native_id)``. Collapses re-ingested scans of the same
target. Because ``finding_id = uuid5(source:source_native_id)`` (Phase 0), the
store already holds one row per exact finding, so this tier is near-identity on
in-store data (~1.0:1) — it earns its keep when the same scan is fed in twice
without going through the idempotent store. It is trivially cheap and always run.
"""

from __future__ import annotations

from collections import defaultdict

from fce.models import Finding


def tier1_clusters(findings: list[Finding]) -> dict[tuple[str, str], list[Finding]]:
    """Group findings by exact identity. Each group is one deduplicated finding."""
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        groups[(f.source, f.source_native_id)].append(f)
    return dict(groups)


def tier1_representatives(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Return ``(representatives, collapsed_count)``.

    The representative is the lowest ``finding_id`` in each exact group, chosen
    deterministically so the downstream fingerprint pass is order-independent.
    """
    groups = tier1_clusters(findings)
    reps = [min(group, key=lambda f: f.finding_id) for group in groups.values()]
    reps.sort(key=lambda f: f.finding_id)
    return reps, len(findings) - len(reps)
