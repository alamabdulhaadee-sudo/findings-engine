"""Tests for the seeded synthetic generator (Phase 2).

The load-bearing test is ``test_synthetic_alias_mutations_are_no_easier_than_real_pairs``:
it is the visible artifact answering "how do you know your generator isn't too easy?"
— synthetic advisory-alias dupes must be missed by Tier 1+2 at least as often as the
11 real GHSA/CVE pairs (both 0 recall until Phase 4).
"""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from fce.dedupe import run_dedup
from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    FixState,
    IdentityClaim,
    IdentityClaimKind,
    SeverityMethod,
    compute_finding_id,
)
from fce.normalize.fingerprint import vuln_fingerprint
from fce.normalize.packages import canonicalize_package
from fce.resolve import resolve_assets
from fce.synth import generate

_CSV = Path(__file__).resolve().parents[1] / "data" / "fixtures" / "known_duplicate_pairs.csv"


def _real(i: int) -> Finding:
    src = "trivy"
    nid = f"real-{i}"
    ts = datetime(2026, 1, 1, tzinfo=UTC)
    return Finding(
        finding_id=compute_finding_id(src, nid),
        source=src,
        source_native_id=nid,
        ocsf_class_uid=2002,
        finding_type=FindingType.VULNERABILITY,
        title=f"finding {i}",
        severity_normalized=50,
        severity_method=SeverityMethod.NATIVE_MAP,
        vuln_id=f"CVE-2020-{1000 + i}",
        package_name="openssl",
        package_ecosystem="deb",
        installed_version="1.1.1",
        fixed_versions=[],
        fix_state=FixState.UNKNOWN,
        identity_claims=[
            IdentityClaim(
                kind=IdentityClaimKind.CONTAINER_IMAGE_DIGEST,
                value=f"sha256:{i:064x}",
                strength=ClaimStrength.STRONG,
                observed_at=ts,
                source=src,
            )
        ],
        first_seen=ts,
        last_seen=ts,
        raw={},
    )


def test_reproducible_same_seed() -> None:
    f1, gt1 = generate(n_assets=60, n_findings=3000, seed=42)
    f2, gt2 = generate(n_assets=60, n_findings=3000, seed=42)
    assert [f.finding_id for f in f1] == [f.finding_id for f in f2]
    assert gt1.to_json_dict() == gt2.to_json_dict()


def test_different_seed_changes_output() -> None:
    _, gt1 = generate(n_assets=60, n_findings=3000, seed=1)
    _, gt2 = generate(n_assets=60, n_findings=3000, seed=2)
    assert gt1.to_json_dict() != gt2.to_json_dict()


def test_hard_negative_fraction_at_least_15pct() -> None:
    _, gt = generate(n_assets=60, n_findings=3000, seed=42)
    assert gt.hard_negative_fraction() >= 0.15


def test_every_duplicate_variant_records_a_present_partner() -> None:
    findings, gt = generate(n_assets=60, n_findings=3000, seed=42)
    ids = {f.finding_id for f in findings}
    assert gt.duplicate_pairs
    for a, b in gt.duplicate_pairs:
        assert a in ids and b in ids
        assert a != b


def test_dupe_and_hard_negative_sets_are_disjoint() -> None:
    _, gt = generate(n_assets=60, n_findings=3000, seed=42)
    assert not (gt.duplicate_pairs & gt.hard_negative_pairs)
    assert not (gt.duplicate_pairs & gt.asset_hard_negative_pairs)
    assert not (gt.asset_hard_negative_pairs & gt.asset_positive_pairs)


def test_all_findings_carry_asset_truth_and_validate() -> None:
    findings, gt = generate(n_assets=60, n_findings=3000, seed=42)
    assert findings
    for f in findings:
        assert f.identity_claims  # model validator guarantees, re-assert intent
        assert f.finding_id in gt.asset_truth


def test_real_findings_are_kept_in_corpus() -> None:
    real = [_real(i) for i in range(20)]
    corpus, gt = generate(real, n_assets=40, n_findings=1000, seed=7)
    corpus_ids = {f.finding_id for f in corpus}
    assert {f.finding_id for f in real} <= corpus_ids
    assert gt.real_finding_ids == {f.finding_id for f in real}


@settings(max_examples=15, deadline=None)
@given(perm=st.permutations(list(range(12))))
def test_real_input_order_does_not_change_output(perm: list[int]) -> None:
    base = [_real(i) for i in range(12)]
    shuffled = [base[i] for i in perm]
    c1, g1 = generate(base, n_assets=30, n_findings=500, seed=99)
    c2, g2 = generate(shuffled, n_assets=30, n_findings=500, seed=99)
    assert [f.finding_id for f in c1] == [f.finding_id for f in c2]
    assert g1.to_json_dict() == g2.to_json_dict()


def _real_pairs_diverge_under_tier2() -> int:
    """How many of the 11 real GHSA/CVE pairs Tier 2 would MERGE (want 0)."""
    with _CSV.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    merged = 0
    for row in rows:
        name, eco = canonicalize_package(row["package"], row["ecosystem"])
        fp_trivy = vuln_fingerprint("asset", row["trivy_id"], eco, name)
        fp_grype = vuln_fingerprint("asset", row["grype_id"], eco, name)
        if fp_trivy == fp_grype:
            merged += 1
    return merged


def test_synthetic_alias_mutations_are_no_easier_than_real_pairs() -> None:
    """Calibration gate: the synthetic advisory-alias dupes must be caught by Tier
    1+2 no more often than the real 11 GHSA/CVE pairs — otherwise the mutation is
    too clean. Both should be 0 (recall) until Phase 4's OSV alias resolution."""
    real_merged = _real_pairs_diverge_under_tier2()
    assert real_merged == 0, "premise broken: a real GHSA/CVE pair already merges under Tier 2"

    findings, gt = generate(n_assets=80, n_findings=6000, seed=42)
    by_id = {f.finding_id: f for f in findings}
    res = resolve_assets(findings)
    ded = run_dedup(findings, res.finding_to_asset, tiers={1, 2})
    issue_of = {fid: iss.issue_id for iss in ded.issues for fid in iss.member_finding_ids}

    # alias dupes = both sides carry an advisory id, but they differ in scheme/value
    alias_pairs = [
        (a, b)
        for a, b in gt.duplicate_pairs
        if by_id[a].vuln_id and by_id[b].vuln_id and by_id[a].vuln_id != by_id[b].vuln_id
    ]
    assert alias_pairs, "generator produced no advisory-alias dupes — test is vacuous"

    caught = sum(
        1
        for a, b in alias_pairs
        if issue_of.get(a) is not None and issue_of.get(a) == issue_of.get(b)
    )
    synth_alias_recall = caught / len(alias_pairs)
    real_recall = 0.0  # real_merged == 0 asserted above
    assert synth_alias_recall <= real_recall, (
        f"synthetic alias dupes are EASIER than the real 11 "
        f"(synthetic recall {synth_alias_recall:.3f} > real {real_recall:.3f}) — mutation too clean"
    )


def test_catchable_dupes_all_merge() -> None:
    """The non-alias duplicates (M1-M7) must all collapse — recall floor on the
    cases Tier 2 is supposed to handle."""
    findings, gt = generate(n_assets=80, n_findings=6000, seed=42)
    by_id = {f.finding_id: f for f in findings}
    res = resolve_assets(findings)
    ded = run_dedup(findings, res.finding_to_asset, tiers={1, 2})
    issue_of = {fid: iss.issue_id for iss in ded.issues for fid in iss.member_finding_ids}
    catch_pairs = [(a, b) for a, b in gt.duplicate_pairs if by_id[a].vuln_id == by_id[b].vuln_id]
    assert catch_pairs
    for a, b in catch_pairs:
        assert issue_of.get(a) is not None and issue_of.get(a) == issue_of.get(b)


def test_hard_negatives_are_refused() -> None:
    """Dedup hard negatives (HN1-HN4) must never share an issue; asset hard
    negatives (HN5/HN6) must never share a resolved asset."""
    findings, gt = generate(n_assets=80, n_findings=6000, seed=42)
    res = resolve_assets(findings)
    ded = run_dedup(findings, res.finding_to_asset, tiers={1, 2})
    issue_of = {fid: iss.issue_id for iss in ded.issues for fid in iss.member_finding_ids}
    for a, b in gt.hard_negative_pairs:
        assert not (issue_of.get(a) is not None and issue_of.get(a) == issue_of.get(b))
    aof = res.finding_to_asset
    for a, b in gt.asset_hard_negative_pairs:
        assert not (aof.get(a) is not None and aof.get(a) == aof.get(b))
    # positive controls (HN7) MUST merge
    for a, b in gt.asset_positive_pairs:
        assert aof.get(a) is not None and aof.get(a) == aof.get(b)
