"""Asset entity resolution: findings -> canonical assets, with contradiction
detection that *refuses* unsafe merges (the load-bearing piece of Phase 1).

Why a gated union-find and not plain connected components: naive connected
components cannot refuse an edge — by the time you compute them, a reused DHCP
address has already fused two hosts. Here every candidate merge passes three
guards *before* it is committed, and every refusal is logged as a MergeDecision
you can read back in ``fce resolve --report``:

  1. Type separation   — a repo and a host never merge (config-gated).
  2. Strong contradiction — no component may hold two values of one STRONG kind
                           (two aws_instance_ids can't be one machine).
  3. Weak eligibility  — a WEAK claim bridges only when corroborated (>=2 sources)
                           and temporally cohesive; and never when it is
                           *polluted* (touches two contradicting strong assets).

STRONG bridges are processed before WEAK, so strong "spines" exist before any
weak claim is tried; a weak claim that would bridge two different strong ids is
then caught by guard 2. Because bridges are a canonically-ordered function of the
finding *set* (see claim_graph), the whole procedure is order-independent.

Coverage (honest): with only STRONG container-digest claims in real data today,
guards 1-3 and the weak paths are exercised by synthetic property tests, not by
real scanner output. First real exercise is Phase 3 (Splunk/Sentinel host/IP).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any

from networkx.utils import UnionFind

from fce.models import (
    Asset,
    ClaimStrength,
    Finding,
    IdentityClaim,
    IdentityClaimKind,
    MergeDecision,
)
from fce.resolve.claim_graph import BridgeGroup, build_bridges, build_meta
from fce.resolve.config import ResolutionConfig, load_resolution_config

_MEMBER_SAMPLE_CAP = 10  # cap the member list stored in evidence to keep rows small


@dataclass
class _Summary:
    """Live identity summary of a component; the guards read this."""

    strong: dict[IdentityClaimKind, set[str]] = field(default_factory=dict)
    weak: dict[IdentityClaimKind, set[str]] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)

    def add(self, kind: IdentityClaimKind, value: str, strength: ClaimStrength) -> None:
        table = self.strong if strength is ClaimStrength.STRONG else self.weak
        table.setdefault(kind, set()).add(value)

    def kinds(self) -> set[IdentityClaimKind]:
        return set(self.strong) | set(self.weak)


def _combine(a: _Summary, b: _Summary) -> _Summary:
    out = _Summary(sources=a.sources | b.sources)
    for src in (a, b):
        for kind, vals in src.strong.items():
            out.strong.setdefault(kind, set()).update(vals)
        for kind, vals in src.weak.items():
            out.weak.setdefault(kind, set()).update(vals)
    return out


class _Components:
    """networkx UnionFind plus per-root identity summaries and the merge guards.

    Roots are internal only — the final partition and every asset_id derive from
    claim *sets*, not from which node happens to be a root, so root selection can
    never leak into output.
    """

    def __init__(self, config: ResolutionConfig) -> None:
        self._uf: Any = UnionFind()
        self._summ: dict[str, _Summary] = {}
        self._config = config

    def add(self, finding_id: str) -> _Summary:
        self._uf[finding_id]  # registers the node (parent = itself)
        return self._summ.setdefault(finding_id, _Summary())

    def find(self, finding_id: str) -> str:
        return str(self._uf[finding_id])

    def summary(self, finding_id: str) -> _Summary:
        return self._summ[self.find(finding_id)]

    def can_merge(self, a: str, b: str) -> tuple[bool, str, dict[str, Any]]:
        return self._check(self.summary(a), self.summary(b))

    def can_merge_roots(self, roots: list[str]) -> tuple[bool, str, dict[str, Any]]:
        """Group check for a weak bridge touching several existing components."""
        acc = self._summ[roots[0]]
        for r in roots[1:]:
            ok, reason, detail = self._check(acc, self._summ[r])
            if not ok:
                # A weak bridge fusing two contradicting strong assets is a reused
                # (polluted) identifier — refuse the whole group, don't pick a side.
                if reason == "strong_contradiction":
                    reason = "ambiguous_weak_claim"
                return False, reason, detail
            acc = _combine(acc, self._summ[r])
        return True, "merge", {}

    def _check(self, sa: _Summary, sb: _Summary) -> tuple[bool, str, dict[str, Any]]:
        # GUARD 1 — type separation.
        if self._config.enforce_type_separation:
            ta = self._config.asset_type(sa.kinds())
            tb = self._config.asset_type(sb.kinds())
            if ta != tb:
                return False, "type_conflict", {"left_type": ta, "right_type": tb}
        # GUARD 2 — strong contradiction: no strong kind may end up with 2 values.
        if self._config.contradiction_detection:
            for kind in set(sa.strong) | set(sb.strong):
                vals = sa.strong.get(kind, set()) | sb.strong.get(kind, set())
                if len(vals) > 1:
                    return (
                        False,
                        "strong_contradiction",
                        {
                            "kind": kind.value,
                            "values": sorted(vals),
                        },
                    )
        return True, "merge", {}

    def merge(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        combined = _combine(self._summ.pop(ra), self._summ.pop(rb))
        self._uf.union(ra, rb)
        self._summ[self.find(a)] = combined

    def to_sets(self) -> Iterator[set[str]]:
        for members in self._uf.to_sets():
            yield {str(m) for m in members}


@dataclass
class ResolutionResult:
    assets: list[Asset]
    finding_to_asset: dict[str, str]
    decisions: list[MergeDecision]
    apparent_asset_count: int
    resolved_asset_count: int

    @property
    def contradictions(self) -> list[MergeDecision]:
        """The refused merges — exactly what ``fce resolve --report`` surfaces."""
        return [d for d in self.decisions if not d.merged]


def resolve_assets(
    findings: list[Finding], config: ResolutionConfig | None = None
) -> ResolutionResult:
    """Resolve findings to canonical ``Asset``s via the gated claim graph."""
    config = config or load_resolution_config()
    if not findings:
        return ResolutionResult([], {}, [], 0, 0)

    meta = build_meta(findings)
    claims_by_finding = {f.finding_id: list(f.identity_claims) for f in findings}
    strong_bridges, weak_bridges = build_bridges(findings, config)

    comp = _Components(config)
    for f in findings:
        summary = comp.add(f.finding_id)
        for c in f.identity_claims:
            value = c.value.strip().lower()
            if value:
                summary.add(c.kind, value, config.strength(c.kind))

    decisions: list[MergeDecision] = []

    # --- STRONG tier: union each bridge's members onto its anchor ---------------
    for bridge in strong_bridges:
        anchor = bridge.members[0]
        unioned = 0
        for member in bridge.members[1:]:
            if comp.find(anchor) == comp.find(member):
                continue
            ok, reason, detail = comp.can_merge(anchor, member)
            if ok:
                comp.merge(anchor, member)
                unioned += 1
            else:
                decisions.append(_refusal(bridge, anchor, member, reason, detail))
        if unioned:
            decisions.append(_accept(bridge, confidence=1.0))

    # --- WEAK tier: group-consistency check, then union or refuse whole group ---
    for bridge in weak_bridges:
        roots = _distinct(comp.find(m) for m in bridge.members)
        if len(roots) < 2:
            continue  # already one component (e.g. a strong bridge got here first)
        ok, reason, detail = comp.can_merge_roots(roots)
        if not ok:
            decisions.append(
                _refusal(bridge, bridge.members[0], bridge.members[-1], reason, detail)
            )
            continue
        anchor = bridge.members[0]
        for member in bridge.members[1:]:
            comp.merge(anchor, member)
        decisions.append(_accept(bridge, confidence=0.7))

    assets, finding_to_asset = _build_assets(comp, meta, claims_by_finding, config, decisions)
    apparent = _apparent_count(findings, config)
    return ResolutionResult(
        assets=assets,
        finding_to_asset=finding_to_asset,
        decisions=decisions,
        apparent_asset_count=apparent,
        resolved_asset_count=len(assets),
    )


# ----- asset construction ----------------------------------------------------


@dataclass
class _AssetAcc:
    asset_type: str
    members: set[str] = field(default_factory=set)
    claims: list[IdentityClaim] = field(default_factory=list)
    provenance: list[MergeDecision] = field(default_factory=list)


def _build_assets(
    comp: _Components,
    meta: dict[str, Any],
    claims_by_finding: dict[str, list[IdentityClaim]],
    config: ResolutionConfig,
    decisions: list[MergeDecision],
) -> tuple[list[Asset], dict[str, str]]:
    # Accepted merges, grouped by the component they landed in (for merge_provenance).
    accepted_by_root: dict[str, list[MergeDecision]] = {}
    for d in decisions:
        if d.merged:
            accepted_by_root.setdefault(comp.find(d.left_id), []).append(d)

    # Accumulate by asset_id. Two components with an identical claim set share an
    # asset_id and ARE the same apparent asset (no information distinguishes them);
    # this can only ever fold *no-strong* components — two components cannot share a
    # strong value without having already merged — so it never overrides property 5.
    accs: dict[str, _AssetAcc] = {}
    for members in comp.to_sets():
        claims = _dedupe_claims(c for fid in members for c in claims_by_finding.get(fid, []))
        asset_type = config.asset_type(c.kind for c in claims)
        asset_id = _asset_id(asset_type, claims, config)
        acc = accs.setdefault(asset_id, _AssetAcc(asset_type=asset_type))
        acc.members.update(members)
        acc.claims.extend(claims)
        acc.provenance.extend(accepted_by_root.get(comp.find(next(iter(members))), []))

    assets: list[Asset] = []
    finding_to_asset: dict[str, str] = {}
    for asset_id, acc in accs.items():
        claims = _dedupe_claims(acc.claims)
        assets.append(
            Asset(
                asset_id=asset_id,
                primary_identifier=_primary_claim(claims, config).value,
                asset_type=acc.asset_type,
                identity_claims=claims,
                merge_provenance=acc.provenance,
            )
        )
        for fid in acc.members:
            finding_to_asset[fid] = asset_id
    assets.sort(key=lambda a: a.asset_id)
    return assets, finding_to_asset


def _dedupe_claims(claims: Iterable[IdentityClaim]) -> list[IdentityClaim]:
    """One claim per (kind, value, strength, source), keeping the earliest sighting."""
    best: dict[tuple[str, str, str, str], IdentityClaim] = {}
    for c in claims:
        value = c.value.strip().lower()
        key = (c.kind.value, value, c.strength.value, c.source)
        existing = best.get(key)
        if existing is None or c.observed_at < existing.observed_at:
            best[key] = c.model_copy(update={"value": value})
    return sorted(best.values(), key=lambda c: (c.kind.value, c.value, c.source))


def _primary_claim(claims: list[IdentityClaim], config: ResolutionConfig) -> IdentityClaim:
    """Strongest claim by kind precedence; ties broken by value for stability."""
    return min(claims, key=lambda c: (config.precedence(c.kind), c.value))


def _asset_id(asset_type: str, claims: list[IdentityClaim], config: ResolutionConfig) -> str:
    """Stable, content-derived id over the component's STRONG claim set.

    Keyed on the strong claims (all of them, not just the primary) so two
    components split apart by a contradiction cannot collide on one strong value;
    falls back to the full claim set when a component has no strong claim.
    """
    strong = sorted(
        {(c.kind.value, c.value) for c in claims if config.strength(c.kind) is ClaimStrength.STRONG}
    )
    keyed = strong or sorted({(c.kind.value, c.value) for c in claims})
    key = asset_type + "||" + ";".join(f"{k}={v}" for k, v in keyed)
    return "ast_" + sha256(key.encode("utf-8")).hexdigest()[:24]


def _apparent_count(findings: list[Finding], config: ResolutionConfig) -> int:
    """Naive pre-resolution asset count: each source's view of each strongest
    identifier as its own silo. Resolution collapses these across sources."""
    silos: set[tuple[str, str]] = set()
    for f in findings:
        claims = f.identity_claims
        if not claims:
            continue
        strongest = min(claims, key=lambda c: (config.precedence(c.kind), c.value.strip().lower()))
        silos.add((f.source, strongest.value.strip().lower()))
    return len(silos)


# ----- MergeDecision helpers -------------------------------------------------


def _distinct(values: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for v in values:
        seen.setdefault(v, None)
    return list(seen)


def _decision_id(*parts: str) -> str:
    return "mrg_" + sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _accept(bridge: BridgeGroup, *, confidence: float) -> MergeDecision:
    return MergeDecision(
        decision_id=_decision_id(
            "identity", "accept", bridge.kind.value, bridge.value, bridge.members[0]
        ),
        tier="identity",
        left_id=bridge.members[0],
        right_id=bridge.members[-1],
        merged=True,
        confidence=confidence,
        evidence={
            "reason": "merge",
            "kind": bridge.kind.value,
            "value": bridge.value,
            "strength": bridge.strength.value,
            "member_count": len(bridge.members),
            "sources": sorted(bridge.sources),
            "members": list(bridge.members[:_MEMBER_SAMPLE_CAP]),
        },
        decided_at=datetime.now(UTC),
    )


def _refusal(
    bridge: BridgeGroup, left: str, right: str, reason: str, detail: dict[str, Any]
) -> MergeDecision:
    return MergeDecision(
        decision_id=_decision_id("identity", "refuse", reason, left, right),
        tier="identity",
        left_id=left,
        right_id=right,
        merged=False,
        confidence=0.0,
        evidence={
            "reason": reason,
            "bridge": {"kind": bridge.kind.value, "value": bridge.value},
            **detail,
        },
        decided_at=datetime.now(UTC),
    )
