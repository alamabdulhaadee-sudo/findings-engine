"""DuckDB persistence. Idempotent upsert on ``finding_id`` so re-ingesting the
same scan produces zero new rows. Structured claims and raw payloads are stored
as JSON text columns; rows that fail the pandera boundary check are quarantined
with a reason rather than dropped.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import duckdb
import pandera.errors as pa_errors
import pandera.polars as pa
import polars as pl

from fce.models import Finding, IdentityClaimKind, ScanOutcome

_FINDING_COLUMNS = [
    "finding_id",
    "source",
    "source_native_id",
    "finding_type",
    "ocsf_class_uid",
    "title",
    "vuln_id",
    "is_cve",
    "cve_ids",
    "cwe_ids",
    "severity_native",
    "severity_normalized",
    "severity_method",
    "package_name",
    "package_ecosystem",
    "installed_version",
    "fixed_versions",
    "fix_state",
    "asset_ref",
    "identity_claims",
    "provenance_claims",
    "first_seen",
    "last_seen",
    "raw",
]

# Ingest-boundary schema. Findings are already pydantic-validated, so this is a
# defence-in-depth check on the columns downstream SQL relies on; violations are
# routed to quarantine, never silently kept.
_BOUNDARY_SCHEMA = pa.DataFrameSchema(
    {
        "finding_id": pa.Column(str, nullable=False, unique=True),
        "source": pa.Column(str, nullable=False),
        "asset_ref": pa.Column(str, nullable=False),
        "severity_normalized": pa.Column(int, pa.Check.in_range(0, 100)),
        "package_ecosystem": pa.Column(str, nullable=True),
    },
    strict=False,
)


def _asset_ref(finding: Finding) -> str:
    for claim in finding.identity_claims:
        if claim.kind is IdentityClaimKind.CONTAINER_IMAGE_DIGEST:
            return claim.value
    return finding.identity_claims[0].value if finding.identity_claims else ""


class DuckDBStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = duckdb.connect(self.path)
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                finding_id VARCHAR PRIMARY KEY,
                source VARCHAR, source_native_id VARCHAR,
                finding_type VARCHAR, ocsf_class_uid INTEGER, title VARCHAR,
                vuln_id VARCHAR, is_cve BOOLEAN, cve_ids JSON, cwe_ids JSON,
                severity_native VARCHAR, severity_normalized INTEGER, severity_method VARCHAR,
                package_name VARCHAR, package_ecosystem VARCHAR, installed_version VARCHAR,
                fixed_versions JSON, fix_state VARCHAR, asset_ref VARCHAR,
                identity_claims JSON, provenance_claims JSON,
                first_seen TIMESTAMP, last_seen TIMESTAMP, raw JSON
            );
            CREATE TABLE IF NOT EXISTS scan_outcomes (
                source VARCHAR, asset_ref VARCHAR, status VARCHAR, eosl BOOLEAN,
                coverage_trustworthy BOOLEAN, os_family VARCHAR, os_name VARCHAR,
                reason VARCHAR, finding_count INTEGER, scanned_at TIMESTAMP, raw JSON,
                PRIMARY KEY (source, asset_ref)
            );
            CREATE TABLE IF NOT EXISTS quarantine (
                source VARCHAR, reason VARCHAR, raw JSON, quarantined_at TIMESTAMP
            );
            -- populated in later phases; created now so the schema is stable
            CREATE TABLE IF NOT EXISTS assets (asset_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS issues (issue_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS remediation_actions (
                action_id VARCHAR PRIMARY KEY, doc JSON
            );
            CREATE TABLE IF NOT EXISTS merge_decisions (decision_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS intel_epss (cve_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS intel_kev (cve_id VARCHAR PRIMARY KEY, doc JSON);
            """
        )

    # ----- writes ------------------------------------------------------------

    def upsert_findings(self, findings: list[Finding]) -> tuple[int, int, int]:
        """Return (inserted, updated, quarantined)."""
        valid, rejected = self._validate(findings)
        for raw, reason in rejected:
            self.add_quarantine("unknown", raw, reason)

        if not valid:
            return 0, 0, len(rejected)

        sources = {f.source for f in valid}
        before = sum(self.count_findings(s) for s in sources)
        placeholders = ", ".join(["?"] * len(_FINDING_COLUMNS))
        self.conn.executemany(
            f"INSERT INTO findings ({', '.join(_FINDING_COLUMNS)}) VALUES ({placeholders}) "
            "ON CONFLICT (finding_id) DO UPDATE SET "
            "last_seen = excluded.last_seen, raw = excluded.raw",
            [self._row(f) for f in valid],
        )
        after = sum(self.count_findings(s) for s in sources)
        inserted = after - before
        return inserted, len(valid) - inserted, len(rejected)

    def upsert_scan_outcome(self, outcome: ScanOutcome) -> None:
        self.conn.execute(
            """
            INSERT INTO scan_outcomes VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT (source, asset_ref) DO UPDATE SET
                status=excluded.status, eosl=excluded.eosl,
                coverage_trustworthy=excluded.coverage_trustworthy,
                finding_count=excluded.finding_count, scanned_at=excluded.scanned_at,
                reason=excluded.reason, raw=excluded.raw
            """,
            [
                outcome.source,
                outcome.asset_ref,
                outcome.status.value,
                outcome.eosl,
                outcome.coverage_trustworthy,
                outcome.os_family,
                outcome.os_name,
                outcome.reason,
                outcome.finding_count,
                outcome.scanned_at,
                json.dumps(outcome.raw),
            ],
        )

    def add_quarantine(self, source: str, raw: dict[str, Any], reason: str) -> None:
        self.conn.execute(
            "INSERT INTO quarantine VALUES (?, ?, ?, ?)",
            [source, reason, json.dumps(raw, default=str), datetime.now()],
        )

    # ----- reads -------------------------------------------------------------

    def _scalar_int(self, sql: str, params: list[Any] | None = None) -> int:
        row = self.conn.execute(sql, params or []).fetchone()
        return int(row[0]) if row else 0

    def count_findings(self, source: str | None = None) -> int:
        if source is None:
            return self._scalar_int("SELECT count(*) FROM findings")
        return self._scalar_int("SELECT count(*) FROM findings WHERE source = ?", [source])

    def quarantine_count(self) -> int:
        return self._scalar_int("SELECT count(*) FROM quarantine")

    def rows(self, sql: str) -> list[dict[str, Any]]:
        cur = self.conn.execute(sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]

    def finding_stat_rows(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT source, asset_ref, vuln_id, is_cve, package_ecosystem, "
            "package_name, installed_version, finding_type, severity_normalized FROM findings"
        )

    def scan_outcome_rows(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT source, asset_ref, status, eosl, coverage_trustworthy, "
            "os_family, os_name, finding_count, reason FROM scan_outcomes"
        )

    # ----- internals ---------------------------------------------------------

    def _validate(
        self, findings: list[Finding]
    ) -> tuple[list[Finding], list[tuple[dict[str, Any], str]]]:
        if not findings:
            return [], []
        frame = pl.DataFrame(
            {
                "finding_id": [f.finding_id for f in findings],
                "source": [f.source for f in findings],
                "asset_ref": [_asset_ref(f) for f in findings],
                "severity_normalized": [f.severity_normalized for f in findings],
                "package_ecosystem": [f.package_ecosystem for f in findings],
            }
        )
        try:
            _BOUNDARY_SCHEMA.validate(frame, lazy=True)
            return findings, []
        except pa_errors.SchemaErrors:
            # Schema breach (should not happen — findings are pydantic-valid). Find
            # the offending rows precisely so the rest still ingest and nothing is
            # dropped silently.
            return self._route_failures(findings)

    def _route_failures(
        self, findings: list[Finding]
    ) -> tuple[list[Finding], list[tuple[dict[str, Any], str]]]:
        valid: list[Finding] = []
        rejected: list[tuple[dict[str, Any], str]] = []
        seen: set[str] = set()
        for f in findings:
            reason = None
            if not f.finding_id:
                reason = "empty finding_id"
            elif f.finding_id in seen:
                reason = "duplicate finding_id"
            elif not _asset_ref(f):
                reason = "no asset_ref (missing identity claim)"
            elif not 0 <= f.severity_normalized <= 100:
                reason = "severity_normalized out of range"
            if reason:
                rejected.append((f.raw, f"pandera boundary: {reason}"))
            else:
                valid.append(f)
                seen.add(f.finding_id)
        return valid, rejected

    def _row(self, f: Finding) -> list[Any]:
        doc = f.model_dump(mode="json")
        return [
            f.finding_id,
            f.source,
            f.source_native_id,
            f.finding_type.value,
            f.ocsf_class_uid,
            f.title,
            f.vuln_id,
            bool(f.cve_ids),
            json.dumps(f.cve_ids),
            json.dumps(f.cwe_ids),
            f.severity_native,
            f.severity_normalized,
            f.severity_method.value,
            f.package_name,
            f.package_ecosystem,
            f.installed_version,
            json.dumps(f.fixed_versions),
            f.fix_state.value if f.fix_state else None,
            _asset_ref(f),
            json.dumps(doc["identity_claims"]),
            json.dumps(doc["provenance_claims"]),
            f.first_seen,
            f.last_seen,
            json.dumps(doc["raw"]),
        ]
