"""Asset resolution: contradiction detection, weak-claim rules, determinism.

These paths are SYNTHETIC-ONLY until Phase 3 — real data carries only STRONG
container-digest claims, so hostnames/IPs/contradictions are constructed here.
Property 5 (strong-claim safety) is the false-merge guard: a false merge hides a
real vulnerability, so precision beats recall (P5).
"""

from __future__ import annotations

import random
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    IdentityClaim,
    IdentityClaimKind,
    SeverityMethod,
    compute_finding_id,
)
from fce.resolve import load_resolution_config, resolve_assets

_T0 = datetime(2026, 8, 1, tzinfo=UTC)


def _claim(
    kind: IdentityClaimKind,
    value: str,
    strength: ClaimStrength,
    source: str,
    observed_at: datetime,
) -> IdentityClaim:
    return IdentityClaim(
        kind=kind, value=value, strength=strength, observed_at=observed_at, source=source
    )


def _finding(
    fid: str,
    source: str,
    claims: list[IdentityClaim],
    *,
    finding_type: FindingType = FindingType.VULNERABILITY,
    last_seen: datetime = _T0,
) -> Finding:
    return Finding(
        finding_id=fid,
        source=source,
        source_native_id=fid,
        ocsf_class_uid=2002,
        finding_type=finding_type,
        title="synthetic",
        severity_normalized=50,
        severity_method=SeverityMethod.IMPUTED_DEFAULT,
        identity_claims=claims,
        first_seen=last_seen,
        last_seen=last_seen,
        raw={},
    )


def _asset_of(result: Any, fid: str) -> str:
    return result.finding_to_asset[fid]


def _strong(kind: IdentityClaimKind, value: str, source: str, ts: datetime = _T0) -> IdentityClaim:
    return _claim(kind, value, ClaimStrength.STRONG, source, ts)


def _weak(kind: IdentityClaimKind, value: str, source: str, ts: datetime = _T0) -> IdentityClaim:
    return _claim(kind, value, ClaimStrength.WEAK, source, ts)


# ----- STRONG-STRONG cross-source merge (the one real-data-covered path) -------


def test_strong_strong_cross_source_merges_to_one_asset() -> None:
    digest = "sha256:abc"
    trivy = _finding(
        "t1", "trivy", [_strong(IdentityClaimKind.CONTAINER_IMAGE_DIGEST, digest, "trivy")]
    )
    grype = _finding(
        "g1", "grype", [_strong(IdentityClaimKind.CONTAINER_IMAGE_DIGEST, digest, "grype")]
    )
    result = resolve_assets([trivy, grype], load_resolution_config())

    assert len(result.assets) == 1
    assert _asset_of(result, "t1") == _asset_of(result, "g1")
    asset = result.assets[0]
    assert asset.asset_type == "container"
    # one accepted identity merge with both sources as evidence
    accepted = [d for d in result.decisions if d.merged]
    assert accepted and sorted(accepted[0].evidence["sources"]) == ["grype", "trivy"]


# ----- Property 5: contradicting STRONG claims never share an asset ------------


def test_contradicting_strong_ids_not_bridged_by_shared_weak_ip() -> None:
    # Two distinct hosts (different aws_instance_id) that happen to share a reused
    # private IP, reported by two different sources within the window. The weak
    # bridge is corroborated, but pollution/contradiction detection must refuse it.
    ip = "10.0.4.12"
    a = _finding(
        "a",
        "splunk",
        [
            _strong(IdentityClaimKind.AWS_INSTANCE_ID, "i-aaa", "splunk"),
            _weak(IdentityClaimKind.PRIVATE_IP, ip, "splunk"),
        ],
    )
    b = _finding(
        "b",
        "sentinel",
        [
            _strong(IdentityClaimKind.AWS_INSTANCE_ID, "i-bbb", "sentinel"),
            _weak(IdentityClaimKind.PRIVATE_IP, ip, "sentinel"),
        ],
    )
    result = resolve_assets([a, b], load_resolution_config())

    assert _asset_of(result, "a") != _asset_of(result, "b")
    refusals = result.contradictions
    assert refusals, "the polluted weak bridge must produce a logged refusal"
    assert refusals[0].evidence["reason"] == "ambiguous_weak_claim"
    assert refusals[0].evidence["bridge"] == {"kind": "private_ip", "value": ip}


def test_type_separation_refuses_host_and_cloud_resource_merge() -> None:
    # Same hostname, but one side is a host (instance id) and the other a cloud
    # resource (arn). A repo/host/cloud_resource are not the same entity.
    host = _finding(
        "h",
        "splunk",
        [
            _strong(IdentityClaimKind.AWS_INSTANCE_ID, "i-1", "splunk"),
            _weak(IdentityClaimKind.HOSTNAME, "web01", "splunk"),
        ],
    )
    cloud = _finding(
        "c",
        "sentinel",
        [
            _strong(IdentityClaimKind.AWS_ARN, "arn:aws:s3:::b", "sentinel"),
            _weak(IdentityClaimKind.HOSTNAME, "web01", "sentinel"),
        ],
    )
    result = resolve_assets([host, cloud], load_resolution_config())

    assert _asset_of(result, "h") != _asset_of(result, "c")
    assert {a.asset_type for a in result.assets} == {"host", "cloud_resource"}
    assert any(d.evidence["reason"] == "type_conflict" for d in result.contradictions)


# ----- Weak-claim eligibility -------------------------------------------------


# These use a shared weak *hostname* to bridge two findings that ALSO carry a
# distinguishing weak identity (different IPs). That is where corroboration and
# time-windowing actually change the outcome; a weak claim that is a finding's
# *only* identity is covered separately below.


def test_weak_hostname_bridge_needs_two_distinct_sources() -> None:
    a = _finding(
        "a",
        "splunk",
        [
            _weak(IdentityClaimKind.HOSTNAME, "web01", "splunk"),
            _weak(IdentityClaimKind.PRIVATE_IP, "10.0.0.1", "splunk"),
        ],
    )
    b = _finding(
        "b",
        "splunk",
        [
            _weak(IdentityClaimKind.HOSTNAME, "web01", "splunk"),
            _weak(IdentityClaimKind.PRIVATE_IP, "10.0.0.2", "splunk"),
        ],
    )
    result = resolve_assets([a, b], load_resolution_config())
    # one tool reporting "web01" twice is not corroboration; the differing IPs keep
    # them as distinct assets.
    assert _asset_of(result, "a") != _asset_of(result, "b")


def test_weak_hostname_bridge_corroborated_within_window_merges() -> None:
    a = _finding(
        "a",
        "splunk",
        [
            _weak(IdentityClaimKind.HOSTNAME, "web01", "splunk", _T0),
            _weak(IdentityClaimKind.PRIVATE_IP, "10.0.0.1", "splunk", _T0),
        ],
        last_seen=_T0,
    )
    b = _finding(
        "b",
        "sentinel",
        [
            _weak(IdentityClaimKind.HOSTNAME, "web01", "sentinel", _T0 + timedelta(hours=1)),
            _weak(IdentityClaimKind.PRIVATE_IP, "10.0.0.2", "sentinel", _T0 + timedelta(hours=1)),
        ],
        last_seen=_T0 + timedelta(hours=1),
    )
    result = resolve_assets([a, b], load_resolution_config())
    # web01 corroborated by two sources within the window -> one host, two IPs.
    assert _asset_of(result, "a") == _asset_of(result, "b")
    assert len(result.assets) == 1
    assert result.assets[0].asset_type == "host"


def test_weak_hostname_bridge_outside_time_window_does_not_merge() -> None:
    a = _finding(
        "a",
        "splunk",
        [
            _weak(IdentityClaimKind.HOSTNAME, "web01", "splunk", _T0),
            _weak(IdentityClaimKind.PRIVATE_IP, "10.0.0.1", "splunk", _T0),
        ],
        last_seen=_T0,
    )
    b = _finding(
        "b",
        "sentinel",
        [
            _weak(IdentityClaimKind.HOSTNAME, "web01", "sentinel", _T0 + timedelta(hours=72)),
            _weak(IdentityClaimKind.PRIVATE_IP, "10.0.0.2", "sentinel", _T0 + timedelta(hours=72)),
        ],
        last_seen=_T0 + timedelta(hours=72),
    )
    result = resolve_assets([a, b], load_resolution_config())
    # same hostname from two sources, but 72h apart -> not corroborated in-window.
    assert _asset_of(result, "a") != _asset_of(result, "b")


def test_identical_weak_only_identity_is_one_asset() -> None:
    # When a finding's ONLY identity is a weak claim and two findings share it
    # exactly, nothing distinguishes them -> one apparent asset. (Merging findings
    # cannot hide a vulnerability; that is a dedup concern, not resolution.)
    a = _finding("a", "splunk", [_weak(IdentityClaimKind.PRIVATE_IP, "10.0.4.12", "splunk")])
    b = _finding("b", "splunk", [_weak(IdentityClaimKind.PRIVATE_IP, "10.0.4.12", "splunk")])
    result = resolve_assets([a, b], load_resolution_config())
    assert _asset_of(result, "a") == _asset_of(result, "b")
    assert len(result.assets) == 1


# ----- Determinism ------------------------------------------------------------


def _partition(result: Any) -> set[frozenset[str]]:
    groups: dict[str, set[str]] = defaultdict(set)
    for fid, aid in result.finding_to_asset.items():
        groups[aid].add(fid)
    return {frozenset(g) for g in groups.values()}


def test_asset_ids_stable_across_runs() -> None:
    findings = [
        _finding(
            "t1", "trivy", [_strong(IdentityClaimKind.CONTAINER_IMAGE_DIGEST, "sha256:x", "trivy")]
        ),
        _finding(
            "g1", "grype", [_strong(IdentityClaimKind.CONTAINER_IMAGE_DIGEST, "sha256:x", "grype")]
        ),
    ]
    first = resolve_assets(findings, load_resolution_config())
    second = resolve_assets(findings, load_resolution_config())
    assert {a.asset_id for a in first.assets} == {a.asset_id for a in second.assets}


# ----- Hypothesis: false-merge guard + commutativity --------------------------


@st.composite
def _findings(draw: st.DrawFn) -> list[Finding]:
    n_assets = draw(st.integers(min_value=1, max_value=4))
    n_findings = draw(st.integers(min_value=1, max_value=12))
    ip_pool = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]  # small pool => IPs get reused
    sources = ["trivy", "grype", "splunk", "sentinel"]
    out: list[Finding] = []
    for i in range(n_findings):
        asset_idx = draw(st.integers(min_value=0, max_value=n_assets - 1))
        source = draw(st.sampled_from(sources))
        hours = draw(st.integers(min_value=0, max_value=96))
        ts = _T0 + timedelta(hours=hours)
        claims = [_strong(IdentityClaimKind.AWS_INSTANCE_ID, f"i-{asset_idx}", source, ts)]
        if draw(st.booleans()):
            claims.append(
                _weak(IdentityClaimKind.PRIVATE_IP, draw(st.sampled_from(ip_pool)), source, ts)
            )
        fid = compute_finding_id(source, f"{i}")
        out.append(_finding(fid, source, claims, last_seen=ts))
    # dedupe accidental finding_id collisions (same source+native id)
    seen: dict[str, Finding] = {f.finding_id: f for f in out}
    return list(seen.values())


@given(_findings())
@settings(max_examples=200)
def test_no_strong_contradiction_within_any_asset(findings: list[Finding]) -> None:
    """Property 5: within a resolved asset, each STRONG kind has one value."""
    result = resolve_assets(findings, load_resolution_config())
    for asset in result.assets:
        by_kind: dict[IdentityClaimKind, set[str]] = defaultdict(set)
        for c in asset.identity_claims:
            if c.strength is ClaimStrength.STRONG:
                by_kind[c.kind].add(c.value)
        for kind, values in by_kind.items():
            assert len(values) == 1, f"asset {asset.asset_id} holds two {kind}: {values}"


@given(_findings(), st.integers(min_value=0, max_value=10_000))
@settings(max_examples=200)
def test_resolution_is_order_independent(findings: list[Finding], seed: int) -> None:
    """Property 2 (resolver level): shuffling input yields the same partition."""
    shuffled = list(findings)
    random.Random(seed).shuffle(shuffled)
    a = resolve_assets(findings, load_resolution_config())
    b = resolve_assets(shuffled, load_resolution_config())
    assert _partition(a) == _partition(b)
    assert {x.asset_id for x in a.assets} == {x.asset_id for x in b.assets}
