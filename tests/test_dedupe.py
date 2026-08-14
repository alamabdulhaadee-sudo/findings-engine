"""Tier 1 + Tier 2 dedup property tests (brief §Property tests 1-4) plus the
cross-source corroboration acceptance check."""

from __future__ import annotations

import random
from datetime import UTC, datetime

from hypothesis import given, settings
from hypothesis import strategies as st

from fce.dedupe import run_dedup
from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    IdentityClaim,
    IdentityClaimKind,
    SeverityMethod,
    compute_finding_id,
)

_T0 = datetime(2026, 8, 1, tzinfo=UTC)


def _digest_claim(source: str) -> IdentityClaim:
    return IdentityClaim(
        kind=IdentityClaimKind.CONTAINER_IMAGE_DIGEST,
        value="sha256:x",
        strength=ClaimStrength.STRONG,
        observed_at=_T0,
        source=source,
    )


def _vuln(
    source: str,
    native_id: str,
    *,
    vuln_id: str | None = "CVE-2023-0001",
    package: str | None = "openssl",
    ecosystem: str | None = "deb",
    ftype: FindingType = FindingType.VULNERABILITY,
    repo: str | None = None,
    file_path: str | None = None,
    snippet_hash: str | None = None,
    cwe: list[str] | None = None,
) -> Finding:
    return Finding(
        finding_id=compute_finding_id(source, native_id),
        source=source,
        source_native_id=native_id,
        ocsf_class_uid=2002,
        finding_type=ftype,
        title=f"{vuln_id} in {package}",
        severity_normalized=75,
        severity_method=SeverityMethod.NATIVE_MAP,
        vuln_id=vuln_id,
        cve_ids=[vuln_id] if vuln_id else [],
        cwe_ids=cwe or [],
        package_name=package,
        package_ecosystem=ecosystem,
        repo=repo,
        file_path=file_path,
        snippet_hash=snippet_hash,
        identity_claims=[_digest_claim(source)],
        first_seen=_T0,
        last_seen=_T0,
        raw={},
    )


# ----- acceptance: same CVE, same image, two scanners -> one issue -------------


def test_same_cve_same_image_two_scanners_merges_with_corroboration_2() -> None:
    trivy = _vuln("trivy", "t1")
    grype = _vuln("grype", "g1")
    fmap = {trivy.finding_id: "asset-1", grype.finding_id: "asset-1"}
    result = run_dedup([trivy, grype], fmap, tiers={1, 2})

    vuln_issues = [i for i in result.issues if i.finding_type is FindingType.VULNERABILITY]
    assert len(vuln_issues) == 1
    issue = vuln_issues[0]
    assert issue.corroboration_count == 2
    assert sorted(issue.contributing_sources) == ["grype", "trivy"]
    assert len(issue.member_finding_ids) == 2
    assert issue.merge_decisions and issue.merge_decisions[0].tier == "fingerprint"


def test_distinct_packages_same_cve_do_not_merge() -> None:
    # openssl and libssl3 under one CVE are two real findings (Phase 0 P5).
    a = _vuln("trivy", "t1", package="openssl")
    b = _vuln("trivy", "t2", package="libssl3")
    fmap = {a.finding_id: "asset-1", b.finding_id: "asset-1"}
    result = run_dedup([a, b], fmap, tiers={1, 2})
    assert len({i.fingerprint for i in result.issues}) == 2


def test_unfingerprintable_finding_becomes_counted_singleton() -> None:
    good = _vuln("trivy", "t1")
    bad = _vuln("trivy", "t2", package=None)  # no package => unkeyable
    fmap = {good.finding_id: "asset-1", bad.finding_id: "asset-1"}
    result = run_dedup([good, bad], fmap, tiers={1, 2})
    assert result.unfingerprintable == 1
    assert any(i.fingerprint.startswith("unfingerprintable:") for i in result.issues)
    # conservation still holds
    members = [fid for i in result.issues for fid in i.member_finding_ids]
    assert sorted(members) == sorted(fmap)


# ----- property tests ---------------------------------------------------------


@st.composite
def _dataset(draw: st.DrawFn) -> tuple[list[Finding], dict[str, str]]:
    n = draw(st.integers(min_value=1, max_value=14))
    assets = ["asset-0", "asset-1", "asset-2"]
    cves = ["CVE-2023-0001", "CVE-2023-0002", "CVE-2024-9999"]
    packages = ["openssl", "libssl3", "zlib1g"]
    sources = ["trivy", "grype"]
    findings: list[Finding] = []
    fmap: dict[str, str] = {}
    for _ in range(n):
        source = draw(st.sampled_from(sources))
        asset = draw(st.sampled_from(assets))
        cve = draw(st.sampled_from(cves))
        pkg = draw(st.sampled_from(packages))
        # native id keyed on the finding's identity so re-draws of the same
        # (source, asset, cve, pkg) collide on finding_id (as they would in reality)
        f = _vuln(source, f"{asset}:{cve}:{pkg}", vuln_id=cve, package=pkg)
        findings.append(f)
        fmap[f.finding_id] = asset
    seen: dict[str, Finding] = {f.finding_id: f for f in findings}
    return list(seen.values()), fmap


def _clusters(result: object) -> set[frozenset[str]]:
    from fce.dedupe.pipeline import DedupResult

    assert isinstance(result, DedupResult)
    return {frozenset(i.member_finding_ids) for i in result.issues}


@given(_dataset())
@settings(max_examples=200)
def test_conservation_every_finding_in_exactly_one_issue(
    dataset: tuple[list[Finding], dict[str, str]],
) -> None:
    findings, fmap = dataset
    result = run_dedup(findings, fmap, tiers={1, 2})
    members = [fid for i in result.issues for fid in i.member_finding_ids]
    assert sorted(members) == sorted(f.finding_id for f in findings)  # partition, no loss/dup


@given(_dataset(), st.integers(min_value=0, max_value=10_000))
@settings(max_examples=200)
def test_commutativity_shuffle_gives_same_clusters(
    dataset: tuple[list[Finding], dict[str, str]], seed: int
) -> None:
    findings, fmap = dataset
    shuffled = list(findings)
    random.Random(seed).shuffle(shuffled)
    assert _clusters(run_dedup(findings, fmap, tiers={1, 2})) == _clusters(
        run_dedup(shuffled, fmap, tiers={1, 2})
    )


@given(_dataset())
@settings(max_examples=200)
def test_idempotence_running_twice_is_stable(
    dataset: tuple[list[Finding], dict[str, str]],
) -> None:
    findings, fmap = dataset
    first = run_dedup(findings, fmap, tiers={1, 2})
    second = run_dedup(findings, fmap, tiers={1, 2})
    assert {i.issue_id: frozenset(i.member_finding_ids) for i in first.issues} == {
        i.issue_id: frozenset(i.member_finding_ids) for i in second.issues
    }


@given(_dataset())
@settings(max_examples=200)
def test_no_vuln_issue_spans_two_assets(
    dataset: tuple[list[Finding], dict[str, str]],
) -> None:
    findings, fmap = dataset
    result = run_dedup(findings, fmap, tiers={1, 2})
    for issue in result.issues:
        assets = {fmap[fid] for fid in issue.member_finding_ids}
        assert len(assets) == 1, f"vuln issue {issue.issue_id} spans {assets}"


def test_sast_issues_are_repo_scoped_and_may_span_assets() -> None:
    # The explicit exception to no-cross-asset: SAST keys on repo/file/snippet, not
    # asset, so the same code flaw vendored into two images is ONE issue.
    a = _vuln(
        "semgrep",
        "s1",
        ftype=FindingType.SAST,
        vuln_id=None,
        package=None,
        repo="git@github.com:acme/app",
        file_path="app/util.py",
        snippet_hash="deadbeef",
        cwe=["CWE-89"],
    )
    b = _vuln(
        "semgrep",
        "s2",
        ftype=FindingType.SAST,
        vuln_id=None,
        package=None,
        repo="git@github.com:acme/app",
        file_path="app/util.py",
        snippet_hash="deadbeef",
        cwe=["CWE-89"],
    )
    fmap = {a.finding_id: "container-A", b.finding_id: "container-B"}
    result = run_dedup([a, b], fmap, tiers={1, 2})
    sast = [i for i in result.issues if i.finding_type is FindingType.SAST]
    assert len(sast) == 1
    assert {fmap[fid] for fid in sast[0].member_finding_ids} == {"container-A", "container-B"}
