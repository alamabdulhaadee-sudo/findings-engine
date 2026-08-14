"""Claim-graph construction: turn findings into candidate merge *bridges*.

A bridge is a ``(kind, value)`` shared by >=2 findings. STRONG bridges are always
candidates (a strong id is globally unique). WEAK bridges are admitted only when
corroborated by >=2 findings from >=2 distinct sources AND temporally cohesive —
a reused DHCP address seen months apart must not fuse two hosts.

Everything here is a **pure function of the finding *set***: bridges are derived
from claims and returned in a canonical order, so shuffling the input cannot
change the resolver's output. That determinism is what makes the commutativity
property test pass.

NOTE (synthetic-only until Phase 3): real data currently carries only STRONG
container-digest claims, so the weak-bridge / time-window / corroboration paths
below are exercised by synthetic property tests, not by real scanner output.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from fce.models import ClaimStrength, Finding, IdentityClaimKind
from fce.resolve.config import ResolutionConfig


@dataclass(frozen=True)
class FindingMeta:
    """The slice of a finding the resolver needs, keyed by finding_id."""

    source: str
    observed_at: datetime
    # claims this finding asserts, normalized: (kind, value)
    claims: tuple[tuple[IdentityClaimKind, str], ...]


@dataclass(frozen=True)
class BridgeGroup:
    """A set of findings that share one ``(kind, value)`` — a candidate merge."""

    kind: IdentityClaimKind
    value: str
    strength: ClaimStrength
    members: tuple[str, ...]  # finding_ids, sorted
    sources: frozenset[str]


def _norm(value: str) -> str:
    return value.strip().lower()


def build_meta(findings: list[Finding]) -> dict[str, FindingMeta]:
    """Extract per-finding identity metadata (claim values normalized once)."""
    meta: dict[str, FindingMeta] = {}
    for f in findings:
        claims = tuple((c.kind, _norm(c.value)) for c in f.identity_claims if _norm(c.value))
        meta[f.finding_id] = FindingMeta(
            source=f.source,
            # last_seen answers "when was this identity last observed" — the right
            # anchor for time-windowing a reused weak claim.
            observed_at=f.last_seen,
            claims=claims,
        )
    return meta


def _group_by_claim(
    meta: dict[str, FindingMeta],
) -> dict[tuple[IdentityClaimKind, str], list[str]]:
    groups: dict[tuple[IdentityClaimKind, str], list[str]] = defaultdict(list)
    for fid, m in meta.items():
        for claim in set(m.claims):  # a finding asserting the same claim twice counts once
            groups[claim].append(fid)
    return groups


def _time_split(
    members: list[str], meta: dict[str, FindingMeta], window: timedelta
) -> list[list[str]]:
    """Split members into runs whose observation span is within ``window``.

    Sorted by time; a new run starts when a member would push the run's span past
    the window. Bounding the *span* (not just consecutive gaps) is the precise
    choice: it stops a slow chain of near-neighbours from bridging two hosts weeks
    apart. Ties broken by finding_id for determinism.
    """
    ordered = sorted(members, key=lambda fid: (meta[fid].observed_at, fid))
    runs: list[list[str]] = []
    current: list[str] = []
    anchor: datetime | None = None
    for fid in ordered:
        ts = meta[fid].observed_at
        if anchor is None or ts - anchor <= window:
            if anchor is None:
                anchor = ts
            current.append(fid)
        else:
            runs.append(current)
            current = [fid]
            anchor = ts
    if current:
        runs.append(current)
    return runs


def build_bridges(
    findings: list[Finding], config: ResolutionConfig
) -> tuple[list[BridgeGroup], list[BridgeGroup]]:
    """Return ``(strong_bridges, weak_bridges)``, each canonically sorted.

    STRONG bridges: any ``(strong_kind, value)`` shared by >=2 findings.
    WEAK bridges: ``(weak_kind, value)`` groups, time-split, then kept only if a
    run has >= ``weak_corroboration_min`` members from >= 2 distinct sources.
    Eligibility here is corroboration + time; the *pollution* check (a weak value
    touching two contradicting strong assets) is applied later in the resolver,
    once strong components exist.
    """
    meta = build_meta(findings)
    groups = _group_by_claim(meta)
    window = timedelta(hours=config.weak_claim_window_hours)

    strong: list[BridgeGroup] = []
    weak: list[BridgeGroup] = []

    for (kind, value), members in groups.items():
        if len(members) < 2:
            continue  # a solitary claim defines its own asset; nothing to bridge
        strength = config.strength(kind)
        if strength is ClaimStrength.STRONG:
            strong.append(
                BridgeGroup(
                    kind=kind,
                    value=value,
                    strength=strength,
                    members=tuple(sorted(members)),
                    sources=frozenset(meta[m].source for m in members),
                )
            )
            continue

        # WEAK: time-split, then require corroboration within each run.
        for run in _time_split(members, meta, window):
            run_sources = frozenset(meta[m].source for m in run)
            if len(run) < config.weak_corroboration_min or len(run_sources) < 2:
                continue  # one tool, or one finding: not corroboration
            weak.append(
                BridgeGroup(
                    kind=kind,
                    value=value,
                    strength=strength,
                    members=tuple(sorted(run)),
                    sources=run_sources,
                )
            )

    strong.sort(key=lambda b: (config.precedence(b.kind), b.value, b.members))
    weak.sort(key=lambda b: (config.precedence(b.kind), b.value, b.members))
    return strong, weak
