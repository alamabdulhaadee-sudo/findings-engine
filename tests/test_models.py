"""Model invariants and JSON round-trip (Phase 0)."""

from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from fce.models import (
    Asset,
    Finding,
    FindingType,
    FixState,
    IdentityClaim,
    Issue,
    MergeDecision,
    ProvenanceClaim,
    RemediationAction,
    ScanOutcome,
    ScanStatus,
    SeverityMethod,
    compute_finding_id,
)
from fce.models.enums import ClaimStrength, IdentityClaimKind, ProvenanceClaimKind

# ----- deterministic helpers -------------------------------------------------


def _claim() -> IdentityClaim:
    return IdentityClaim(
        kind=IdentityClaimKind.CONTAINER_IMAGE_DIGEST,
        value="sha256:deadbeef",
        strength=ClaimStrength.STRONG,
        observed_at=datetime(2026, 8, 10, tzinfo=UTC),
        source="trivy",
    )


def _finding(**overrides: Any) -> Finding:
    base: dict[str, Any] = dict(
        finding_id=compute_finding_id("trivy", "abc"),
        source="trivy",
        source_native_id="abc",
        ocsf_class_uid=2002,
        finding_type=FindingType.VULNERABILITY,
        title="CVE-2023-0464 in openssl",
        severity_normalized=75,
        severity_method=SeverityMethod.NATIVE_MAP,
        identity_claims=[_claim()],
        first_seen=datetime(2026, 8, 10, tzinfo=UTC),
        last_seen=datetime(2026, 8, 10, tzinfo=UTC),
        raw={"VulnerabilityID": "CVE-2023-0464"},
    )
    base.update(overrides)
    return Finding(**base)


# ----- invariants ------------------------------------------------------------


def test_finding_id_is_idempotent() -> None:
    assert compute_finding_id("trivy", "abc") == compute_finding_id("trivy", "abc")
    assert compute_finding_id("trivy", "abc") != compute_finding_id("grype", "abc")
    assert compute_finding_id("trivy", "abc") != compute_finding_id("trivy", "abd")


def test_finding_requires_identity_claim() -> None:
    with pytest.raises(ValidationError, match="at least one IdentityClaim"):
        _finding(identity_claims=[])


def test_raw_is_retained() -> None:
    f = _finding(raw={"keep": "me", "nested": {"a": [1, 2, 3]}})
    assert f.raw == {"keep": "me", "nested": {"a": [1, 2, 3]}}
    assert "keep" in f.model_dump_json()


# ----- scan-outcome rule (absence of findings != safety) ---------------------


@pytest.mark.parametrize(
    ("status", "eosl", "trustworthy"),
    [
        (ScanStatus.SCANNED, False, True),
        (ScanStatus.SCANNED, True, False),  # EOSL: coverage not trustworthy
        (ScanStatus.PARTIAL, False, False),
        (ScanStatus.SKIPPED, False, False),
        (ScanStatus.ERROR, False, False),
    ],
)
def test_scan_coverage_trustworthy(status: ScanStatus, eosl: bool, trustworthy: bool) -> None:
    outcome = ScanOutcome(
        source="trivy",
        asset_ref="sha256:abc",
        status=status,
        eosl=eosl,
        finding_count=0,
        scanned_at=datetime(2026, 8, 10, tzinfo=UTC),
    )
    # zero findings only license "clean" when coverage is trustworthy
    assert outcome.coverage_trustworthy is trustworthy


# ----- downstream entities construct cleanly ---------------------------------


def test_downstream_entities_smoke() -> None:
    md = MergeDecision(
        decision_id="d1",
        tier="fingerprint",
        left_id="f1",
        right_id="f2",
        merged=True,
        confidence=1.0,
        evidence={"key": "asset:cve:eco:pkg"},
        decided_at=datetime(2026, 8, 10, tzinfo=UTC),
    )
    Asset(
        asset_id="a1",
        primary_identifier="sha256:abc",
        asset_type="container",
        identity_claims=[_claim()],
        merge_provenance=[md],
    )
    Issue(
        issue_id="i1",
        fingerprint="fp",
        asset_id="a1",
        finding_type=FindingType.VULNERABILITY,
        canonical_title="openssl CVE-2023-0464",
        member_finding_ids=["f1", "f2"],
        contributing_sources=["trivy", "grype"],
        corroboration_count=2,
        merge_decisions=[md],
    )
    RemediationAction(
        action_id="r1",
        root_cause_kind="single",
        root_cause_value="openssl",
        fix_description="upgrade openssl",
        resolved_issue_ids=["i1"],
        affected_asset_ids=["a1"],
        score=75.0,
        factor_contributions={"severity": 75.0},
        explanation="high severity, internet facing",
    )
    _ = FixState.NOT_FIXED, ProvenanceClaimKind.BASE_IMAGE_DIGEST  # names exist


# ----- JSON round-trip (Hypothesis) ------------------------------------------

_safe_text = st.text(st.characters(codec="utf-8"), max_size=32)
_opt_text = st.none() | _safe_text
_bounded_int = st.integers(min_value=-(10**12), max_value=10**12)

_json = st.recursive(
    st.none()
    | st.booleans()
    | _bounded_int
    | st.floats(allow_nan=False, allow_infinity=False)
    | _safe_text,
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(_safe_text, children, max_size=4)
    ),
    max_leaves=8,
)

_identity_claims = st.lists(
    st.builds(
        IdentityClaim,
        kind=st.sampled_from(IdentityClaimKind),
        value=_safe_text,
        strength=st.sampled_from(ClaimStrength),
        observed_at=st.datetimes(),
        source=_safe_text,
    ),
    min_size=1,
    max_size=3,
)

_provenance_claims = st.lists(
    st.builds(
        ProvenanceClaim,
        kind=st.sampled_from(ProvenanceClaimKind),
        value=_safe_text,
    ),
    max_size=2,
)


@given(
    st.builds(
        Finding,
        finding_id=st.uuids().map(str),
        source=_safe_text,
        source_native_id=_safe_text,
        ocsf_class_uid=_bounded_int,
        finding_type=st.sampled_from(FindingType),
        title=_safe_text,
        description=_opt_text,
        severity_native=_opt_text,
        severity_normalized=st.integers(min_value=0, max_value=100),
        severity_method=st.sampled_from(SeverityMethod),
        cve_ids=st.lists(_safe_text, max_size=3),
        cwe_ids=st.lists(_safe_text, max_size=3),
        cvss_vector=_opt_text,
        package_name=_opt_text,
        package_ecosystem=_opt_text,
        installed_version=_opt_text,
        fixed_versions=st.lists(_safe_text, max_size=3),
        fix_state=st.none() | st.sampled_from(FixState),
        repo=_opt_text,
        file_path=_opt_text,
        line_start=st.none() | _bounded_int,
        line_end=st.none() | _bounded_int,
        snippet_hash=_opt_text,
        rule_id=_opt_text,
        rule_family=_opt_text,
        mitre_techniques=st.lists(_safe_text, max_size=3),
        control_id=_opt_text,
        identity_claims=_identity_claims,
        provenance_claims=_provenance_claims,
        first_seen=st.datetimes(),
        last_seen=st.datetimes(),
        raw=st.dictionaries(_safe_text, _json, max_size=5),
    )
)
def test_finding_json_round_trip_is_lossless(finding: Finding) -> None:
    assert Finding.model_validate_json(finding.model_dump_json()) == finding
