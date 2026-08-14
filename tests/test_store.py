"""DuckDB store: idempotency, scan outcomes, quarantine (Phase 0), plus Phase 1
resolution/dedup persistence — exercised against a REAL DuckDB connection,
including the Phase-0 schema-migration path a positional INSERT breaks on."""

import json
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from fce.dedupe import run_dedup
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
from fce.resolve import resolve_assets
from fce.store.duckdb_store import DuckDBStore

_TS = datetime(2026, 8, 10, tzinfo=UTC)


def _finding(native: str, source: str = "trivy") -> Finding:
    claim = IdentityClaim(
        kind=IdentityClaimKind.CONTAINER_IMAGE_DIGEST,
        value="sha256:abc",
        strength=ClaimStrength.STRONG,
        observed_at=_TS,
        source=source,
    )
    return Finding(
        finding_id=compute_finding_id(source, native),
        source=source,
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


# ----- Phase 1 resolution/dedup persistence (real connection) -----------------


def test_replace_resolution_roundtrips_on_disk(tmp_path: Path) -> None:
    store = DuckDBStore(tmp_path / "fce.duckdb")
    store.upsert_findings([_finding("a"), _finding("b")])
    result = resolve_assets(store.read_findings())
    store.replace_resolution(result.assets, result.finding_to_asset, result.decisions)

    assert store.count_assets() == 1  # same digest -> one asset
    assert len(store.finding_asset_map()) == 2
    rows = store.rows("SELECT tier, merged, doc FROM merge_decisions")
    assert rows, "the accepted digest bridge must persist a decision"
    for r in rows:
        assert r["tier"] == "identity"
        assert json.loads(r["doc"])["tier"] == "identity"  # doc is real JSON, not "identity"
    store.close()


def test_replace_resolution_survives_phase0_schema_migration(tmp_path: Path) -> None:
    """Regression for the column-order crash: a merge_decisions table created in the
    Phase-0 (doc-only) shape gets tier/merged ALTERed onto the END, so the columns
    are (decision_id, doc, tier, merged). A positional INSERT sends "identity" into
    the JSON `doc` column and raises ConversionException. Named-column INSERT must
    survive it. Unit tests on a fresh DB never hit this path."""
    db = tmp_path / "legacy.duckdb"
    con = duckdb.connect(str(db))
    con.execute("CREATE TABLE merge_decisions (decision_id VARCHAR PRIMARY KEY, doc JSON)")
    con.close()

    store = DuckDBStore(db)  # _init_schema ALTERs tier/merged onto the end
    cols = [
        r[0]
        for r in store.conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name='merge_decisions' ORDER BY ordinal_position"
        ).fetchall()
    ]
    assert cols == ["decision_id", "doc", "tier", "merged"], "the hostile column order"

    store.upsert_findings([_finding("a"), _finding("b")])
    result = resolve_assets(store.read_findings())
    store.replace_resolution(
        result.assets, result.finding_to_asset, result.decisions
    )  # must not raise

    rows = store.rows("SELECT tier, doc FROM merge_decisions")
    assert rows and rows[0]["tier"] == "identity"
    assert json.loads(rows[0]["doc"])["tier"] == "identity"
    store.close()


def test_full_resolve_then_dedupe_roundtrip_persists_corroborated_issue(tmp_path: Path) -> None:
    store = DuckDBStore(tmp_path / "fce.duckdb")
    store.upsert_findings([_finding("t", source="trivy"), _finding("g", source="grype")])

    result = resolve_assets(store.read_findings())
    store.replace_resolution(result.assets, result.finding_to_asset, result.decisions)
    dedup = run_dedup(store.read_findings(), store.finding_asset_map(), tiers={1, 2})
    store.replace_dedup(dedup.issues, dedup.decisions)

    assert store.count_issues() == 1  # same CVE+package on one asset, two scanners
    issue = store.read_issue(dedup.issues[0].issue_id)
    assert issue is not None
    assert issue.corroboration_count == 2
    assert sorted(issue.contributing_sources) == ["grype", "trivy"]
    # identity decisions survive a dedup pass; fingerprint decisions are added
    tiers = {r["tier"] for r in store.rows("SELECT tier FROM merge_decisions")}
    assert {"identity", "fingerprint"} <= tiers
    store.close()
