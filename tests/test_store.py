"""DuckDB store: idempotency, scan outcomes, quarantine (Phase 0)."""

from datetime import UTC, datetime

from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    IdentityClaim,
    IdentityClaimKind,
    ScanOutcome,
    ScanStatus,
    SeverityMethod,
    compute_finding_id,
)
from fce.store.duckdb_store import DuckDBStore

_TS = datetime(2026, 8, 10, tzinfo=UTC)


def _finding(native: str) -> Finding:
    claim = IdentityClaim(
        kind=IdentityClaimKind.CONTAINER_IMAGE_DIGEST,
        value="sha256:abc",
        strength=ClaimStrength.STRONG,
        observed_at=_TS,
        source="trivy",
    )
    return Finding(
        finding_id=compute_finding_id("trivy", native),
        source="trivy",
        source_native_id=native,
        ocsf_class_uid=2002,
        finding_type=FindingType.VULNERABILITY,
        title="t",
        severity_normalized=50,
        severity_method=SeverityMethod.NATIVE_MAP,
        vuln_id="CVE-2020-0001",
        cve_ids=["CVE-2020-0001"],
        package_name="openssl",
        package_ecosystem="deb",
        identity_claims=[claim],
        first_seen=_TS,
        last_seen=_TS,
        raw={"x": 1},
    )


def test_upsert_is_idempotent() -> None:
    store = DuckDBStore(":memory:")
    findings = [_finding("a"), _finding("b")]
    assert store.upsert_findings(findings) == (2, 0, 0)
    assert store.count_findings() == 2
    # Re-ingesting the identical scan produces ZERO new rows.
    new, same, quarantined = store.upsert_findings(findings)
    assert new == 0
    assert same == 2
    assert quarantined == 0
    assert store.count_findings() == 2


def test_scan_outcome_persists_trust_flag() -> None:
    store = DuckDBStore(":memory:")
    store.upsert_scan_outcome(
        ScanOutcome(
            source="trivy",
            asset_ref="sha256:abc",
            status=ScanStatus.PARTIAL,
            eosl=True,
            finding_count=0,
            scanned_at=_TS,
        )
    )
    rows = store.scan_outcome_rows()
    assert len(rows) == 1
    assert rows[0]["eosl"] is True
    assert rows[0]["coverage_trustworthy"] is False


def test_quarantine_is_recorded() -> None:
    store = DuckDBStore(":memory:")
    store.add_quarantine("trivy", {"bad": 1}, "boom")
    assert store.quarantine_count() == 1
