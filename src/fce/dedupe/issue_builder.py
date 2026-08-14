"""Build ``Issue`` objects from Tier 2 fingerprint groups.

An Issue is the collapse of every finding sharing one ``(asset_id, fingerprint)``.
``corroboration_count`` is the number of **distinct sources** — two tools agreeing
is real signal for Phase 6 scoring; one tool reporting twice is not. Severity is
not stored on the Issue (the model keeps it per-finding); its spread is retained
in the merge decision's evidence so scanner disagreement is not lost.
"""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256

from fce.models import Finding, Issue, MergeDecision

_MEMBER_SAMPLE_CAP = 10


def build_issue(fingerprint: str, asset_id: str, members: list[Finding]) -> Issue:
    ordered = sorted(members, key=lambda f: f.finding_id)
    sources = sorted({f.source for f in ordered})
    decisions: list[MergeDecision] = []
    if len(ordered) > 1:
        decisions.append(_fingerprint_decision(fingerprint, ordered, sources))
    return Issue(
        issue_id="iss_" + sha256(fingerprint.encode("utf-8")).hexdigest()[:24],
        fingerprint=fingerprint,
        asset_id=asset_id,
        finding_type=ordered[0].finding_type,
        canonical_title=_canonical_title(ordered),
        member_finding_ids=[f.finding_id for f in ordered],
        contributing_sources=sources,
        corroboration_count=len(sources),
        merge_decisions=decisions,
    )


def _canonical_title(members: list[Finding]) -> str:
    """Pick the single richest title — do not concatenate across sources.

    Prefers the member with the longest description; degrades to the longest
    title when descriptions are absent (they are not persisted in the store, so
    stored findings fall back to title). Deterministic tie-break on finding_id.
    """
    pool = [f for f in members if f.description] or members
    best = max(pool, key=lambda f: (len(f.description or ""), len(f.title), f.finding_id))
    return best.title


def _fingerprint_decision(
    fingerprint: str, members: list[Finding], sources: list[str]
) -> MergeDecision:
    severities = [f.severity_normalized for f in members]
    return MergeDecision(
        decision_id="mrg_" + sha256(f"fp|{fingerprint}".encode()).hexdigest()[:16],
        tier="fingerprint",
        left_id=members[0].finding_id,
        right_id=members[-1].finding_id,
        merged=True,
        confidence=1.0,
        evidence={
            "fingerprint": fingerprint,
            "member_count": len(members),
            "sources": sources,
            # scanner disagreement is itself informative — keep the spread
            "severity_spread": {"min": min(severities), "max": max(severities)},
            "members": [f.finding_id for f in members[:_MEMBER_SAMPLE_CAP]],
        },
        decided_at=datetime.now(UTC),
    )
