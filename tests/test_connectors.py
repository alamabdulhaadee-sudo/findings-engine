"""Connector tests against committed trimmed fixtures (Phase 0)."""

import json
from datetime import UTC, datetime
from pathlib import Path

from fce.connectors import CONNECTORS, IngestContext
from fce.models import ClaimStrength, FindingType, FixState, IdentityClaimKind, ScanStatus
from fce.normalize.fingerprint import vuln_fingerprint

FIX = Path("data/fixtures")
_DIGEST = "sha256:1d52838af602b4b5a831beb13a0e4d073280665ea7be7f69ce2382f29c5a613f"


def _read(source: str, name: str):  # type: ignore[no-untyped-def]
    payload = json.loads((FIX / source / name).read_text())
    ctx = IngestContext(target=name, scanned_at=datetime(2026, 8, 10, tzinfo=UTC))
    return CONNECTORS[source].read(payload, ctx)


def _digest(finding) -> str:  # type: ignore[no-untyped-def]
    return next(
        c.value
        for c in finding.identity_claims
        if c.kind is IdentityClaimKind.CONTAINER_IMAGE_DIGEST
    )


def test_trivy_emits_strong_image_digest_claim() -> None:
    res = _read("trivy", "python_sample.json")
    assert res.findings
    for f in res.findings:
        claims = [
            c for c in f.identity_claims if c.kind is IdentityClaimKind.CONTAINER_IMAGE_DIGEST
        ]
        assert claims and claims[0].strength is ClaimStrength.STRONG
        assert claims[0].value == _DIGEST


def test_both_scanners_claim_the_same_asset() -> None:
    # This shared STRONG digest is what proves Trivy and Grype saw one asset.
    t = _read("trivy", "python_sample.json").findings[0]
    g = _read("grype", "python_sample.json").findings[0]
    assert _digest(t) == _digest(g) == _DIGEST


def test_trivy_parses_lang_pkg_fields() -> None:
    pip = next(f for f in _read("trivy", "python_sample.json").findings if f.package_name == "pip")
    assert pip.package_ecosystem == "pypi"
    assert pip.vuln_id == "CVE-2023-5752"
    assert "CVE-2023-5752" in pip.cve_ids
    assert pip.fixed_versions and pip.fix_state is FixState.FIXED
    assert pip.finding_type is FindingType.VULNERABILITY
    assert pip.raw  # raw payload retained


def test_siblings_stay_apart_but_cross_tool_findings_align() -> None:
    grype = _read("grype", "python_sample.json").findings
    trivy = _read("trivy", "python_sample.json").findings

    # Grype reports CVE-2025-15467 on BOTH openssl and libssl3 -> two findings.
    siblings = [f for f in grype if f.vuln_id == "CVE-2025-15467"]
    assert {f.package_name for f in siblings} == {"openssl", "libssl3"}

    def fp(f):  # type: ignore[no-untyped-def]
        return vuln_fingerprint("asset-1", f.vuln_id, f.package_ecosystem, f.package_name)

    g_libssl = next(f for f in siblings if f.package_name == "libssl3")
    g_openssl = next(f for f in siblings if f.package_name == "openssl")
    t_libssl = next(
        f for f in trivy if f.vuln_id == "CVE-2025-15467" and f.package_name == "libssl3"
    )
    assert fp(t_libssl) == fp(g_libssl)  # same asset+cve+pkg across tools -> one issue
    assert fp(g_libssl) != fp(g_openssl)  # siblings -> two issues


def test_trivy_eosl_scan_is_not_trustworthy() -> None:
    outcome = _read("trivy", "ubuntu_eosl_sample.json").outcome
    assert outcome.eosl is True
    assert outcome.status is ScanStatus.PARTIAL
    assert outcome.coverage_trustworthy is False
    assert outcome.finding_count == 0  # zero findings here must NOT read as "clean"


def test_grype_scan_is_scanned_and_trustworthy() -> None:
    outcome = _read("grype", "python_sample.json").outcome
    assert outcome.status is ScanStatus.SCANNED
    assert outcome.eosl is False
    assert outcome.coverage_trustworthy is True


def test_malformed_record_is_quarantined_not_dropped() -> None:
    payload = {
        "source": {"target": {"repoDigests": ["x@sha256:" + "a" * 64]}},
        "distro": {},
        "matches": [{"artifact": {"name": "x"}}],  # missing 'vulnerability'
    }
    ctx = IngestContext(target="bad", scanned_at=datetime(2026, 8, 10, tzinfo=UTC))
    res = CONNECTORS["grype"].read(payload, ctx)
    assert res.findings == []
    assert len(res.quarantined) == 1
    assert "grype parse error" in res.quarantined[0][1]
