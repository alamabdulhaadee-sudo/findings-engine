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

from fce.models import (
    Asset,
    Finding,
    FindingType,
    FixState,
    IdentityClaim,
    IdentityClaimKind,
    Issue,
    MergeDecision,
    ProvenanceClaim,
    ScanOutcome,
    SeverityMethod,
)

# Phase-3 additions, in ALTER order (also the tail of a fresh CREATE). Kept as a
# named list so the migration loop and the fresh-schema DDL cannot drift apart.
_FINDING_PHASE3_COLUMNS: list[tuple[str, str]] = [
    ("description", "VARCHAR"),
    ("cvss_vector", "VARCHAR"),
    ("repo", "VARCHAR"),
    ("file_path", "VARCHAR"),
    ("line_start", "INTEGER"),
    ("line_end", "INTEGER"),
    ("snippet_hash", "VARCHAR"),
    ("rule_id", "VARCHAR"),
    ("rule_family", "VARCHAR"),
    ("mitre_techniques", "JSON"),
    ("control_id", "VARCHAR"),
    ("resource", "VARCHAR"),
]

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
    *(name for name, _ in _FINDING_PHASE3_COLUMNS),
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
                first_seen TIMESTAMP, last_seen TIMESTAMP, raw JSON,
                -- Phase 3: SAST/misconfig/detection columns. Nullable — vuln findings
                -- leave them empty. read_findings() rehydrates them so the SAST and
                -- misconfiguration fingerprint branches key on real values instead of
                -- silently routing every non-vuln finding to the unfingerprintable bucket.
                description VARCHAR, cvss_vector VARCHAR,
                repo VARCHAR, file_path VARCHAR, line_start INTEGER, line_end INTEGER,
                snippet_hash VARCHAR, rule_id VARCHAR, rule_family VARCHAR,
                mitre_techniques JSON, control_id VARCHAR, resource VARCHAR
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
            -- Phase 1 populates assets / finding_assets / merge_decisions; issues in
            -- Part B. finding_assets is the resolver's finding_id -> asset_id map that
            -- Tier 2 fingerprints key on.
            CREATE TABLE IF NOT EXISTS assets (asset_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS finding_assets (
                finding_id VARCHAR PRIMARY KEY, asset_id VARCHAR
            );
            CREATE TABLE IF NOT EXISTS issues (issue_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS remediation_actions (
                action_id VARCHAR PRIMARY KEY, doc JSON
            );
            -- tier/merged are lifted out of the doc so a re-resolve can wipe only its
            -- own ('identity') decisions and reports can filter without parsing JSON.
            CREATE TABLE IF NOT EXISTS merge_decisions (
                decision_id VARCHAR PRIMARY KEY, tier VARCHAR, merged BOOLEAN, doc JSON
            );
            CREATE TABLE IF NOT EXISTS intel_epss (cve_id VARCHAR PRIMARY KEY, doc JSON);
            CREATE TABLE IF NOT EXISTS intel_kev (cve_id VARCHAR PRIMARY KEY, doc JSON);
            """
        )
        # Migrate a Phase-0 merge_decisions table (doc-only) to carry tier/merged.
        # ALTER appends columns at the END, so afterwards the order is
        # (decision_id, doc, tier, merged) — every INSERT into this table MUST name
        # its columns, never rely on position (see _insert_decisions).
        for column, decl in (("tier", "VARCHAR"), ("merged", "BOOLEAN")):
            self.conn.execute(
                f"ALTER TABLE merge_decisions ADD COLUMN IF NOT EXISTS {column} {decl}"
            )
        # Phase 3: migrate a Phase-0/1/2 findings table in place. ALTER appends at
        # the END, so the upgraded column order differs from a fresh CREATE — the
        # findings INSERT already names its columns (upsert_findings), so this is
        # safe. This is the real default-DB path a user hits; test_store covers it.
        for column, decl in _FINDING_PHASE3_COLUMNS:
            self.conn.execute(f"ALTER TABLE findings ADD COLUMN IF NOT EXISTS {column} {decl}")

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

    def read_findings(self) -> list[Finding]:
        """Rehydrate stored findings into ``Finding`` objects for resolve/dedupe.

        Reconstructs every persisted column: identity claims, timestamps, the
        vulnerability fields the Tier 2 vuln fingerprint needs, AND (Phase 3) the
        SAST/misconfig/detection fields — ``repo``/``file_path``/``snippet_hash``/
        ``rule_id``/``rule_family``/``mitre_techniques``/``control_id``/``resource``
        — so those fingerprint branches key on real values instead of routing every
        non-vuln finding to the unfingerprintable bucket.
        """
        rows = self.rows(
            "SELECT finding_id, source, source_native_id, finding_type, ocsf_class_uid, "
            "title, description, vuln_id, cve_ids, cwe_ids, cvss_vector, severity_native, "
            "severity_normalized, severity_method, package_name, package_ecosystem, "
            "installed_version, fixed_versions, fix_state, repo, file_path, line_start, "
            "line_end, snippet_hash, rule_id, rule_family, mitre_techniques, control_id, "
            "resource, identity_claims, provenance_claims, first_seen, last_seen, raw "
            "FROM findings"
        )
        return [self._finding_from_row(r) for r in rows]

    @staticmethod
    def _finding_from_row(r: dict[str, Any]) -> Finding:
        def _jl(value: Any) -> Any:
            return json.loads(value) if value else []

        return Finding(
            finding_id=r["finding_id"],
            source=r["source"],
            source_native_id=r["source_native_id"],
            ocsf_class_uid=r["ocsf_class_uid"],
            finding_type=FindingType(r["finding_type"]),
            title=r["title"],
            description=r["description"],
            vuln_id=r["vuln_id"],
            cve_ids=_jl(r["cve_ids"]),
            cwe_ids=_jl(r["cwe_ids"]),
            cvss_vector=r["cvss_vector"],
            severity_native=r["severity_native"],
            severity_normalized=r["severity_normalized"],
            severity_method=SeverityMethod(r["severity_method"]),
            package_name=r["package_name"],
            package_ecosystem=r["package_ecosystem"],
            installed_version=r["installed_version"],
            fixed_versions=_jl(r["fixed_versions"]),
            fix_state=FixState(r["fix_state"]) if r["fix_state"] else None,
            repo=r["repo"],
            file_path=r["file_path"],
            line_start=r["line_start"],
            line_end=r["line_end"],
            snippet_hash=r["snippet_hash"],
            rule_id=r["rule_id"],
            rule_family=r["rule_family"],
            mitre_techniques=_jl(r["mitre_techniques"]),
            control_id=r["control_id"],
            resource=r["resource"],
            identity_claims=[IdentityClaim.model_validate(c) for c in _jl(r["identity_claims"])],
            provenance_claims=[
                ProvenanceClaim.model_validate(c) for c in _jl(r["provenance_claims"])
            ],
            first_seen=r["first_seen"],
            last_seen=r["last_seen"],
            raw=json.loads(r["raw"]) if r["raw"] else {},
        )

    # ----- resolution persistence (Phase 1) ----------------------------------

    def replace_resolution(
        self,
        assets: list[Asset],
        finding_to_asset: dict[str, str],
        decisions: list[MergeDecision],
    ) -> None:
        """Persist a fresh resolution, replacing any prior one.

        Re-resolution invalidates everything downstream (asset_ids may change), so
        this clears assets, the finding->asset map, issues, and every merge
        decision before writing the new asset graph and its identity decisions.
        """
        self.conn.execute("DELETE FROM issues")
        self.conn.execute("DELETE FROM merge_decisions")
        self.conn.execute("DELETE FROM finding_assets")
        self.conn.execute("DELETE FROM assets")
        if assets:
            self.conn.executemany(
                "INSERT INTO assets (asset_id, doc) VALUES (?, ?)",
                [(a.asset_id, json.dumps(a.model_dump(mode="json"))) for a in assets],
            )
        if finding_to_asset:
            self.conn.executemany(
                "INSERT INTO finding_assets (finding_id, asset_id) VALUES (?, ?)",
                list(finding_to_asset.items()),
            )
        self._insert_decisions(decisions)

    def _insert_decisions(self, decisions: list[MergeDecision]) -> None:
        if not decisions:
            return
        # Named columns, NOT positional: a Phase-0 merge_decisions table migrated via
        # ALTER ADD COLUMN has (decision_id, doc, tier, merged) order, and a positional
        # INSERT would send "identity" into the JSON `doc` column and crash.
        self.conn.executemany(
            "INSERT INTO merge_decisions (decision_id, tier, merged, doc) "
            "VALUES (?, ?, ?, ?) ON CONFLICT (decision_id) DO NOTHING",
            [
                (d.decision_id, d.tier, d.merged, json.dumps(d.model_dump(mode="json")))
                for d in decisions
            ],
        )

    def finding_asset_map(self) -> dict[str, str]:
        return {r["finding_id"]: r["asset_id"] for r in self.rows("SELECT * FROM finding_assets")}

    def count_assets(self) -> int:
        return self._scalar_int("SELECT count(*) FROM assets")

    def asset_labels(self) -> dict[str, str]:
        """asset_id -> human label (OS name from scan coverage, else short digest)."""
        outcomes = {
            o["asset_ref"]: o
            for o in self.rows("SELECT asset_ref, os_family, os_name FROM scan_outcomes")
        }
        labels: dict[str, str] = {}
        for a in self.rows("SELECT asset_id, doc FROM assets"):
            doc = json.loads(a["doc"])
            digest = doc["primary_identifier"]
            o = outcomes.get(digest)
            labels[a["asset_id"]] = (
                f"{o['os_family']} {o['os_name']}" if o and o["os_family"] else digest[:19]
            )
        return labels

    # ----- dedup persistence (Phase 1 Part B) --------------------------------

    def replace_dedup(self, issues: list[Issue], decisions: list[MergeDecision]) -> None:
        """Persist issues + their merge decisions, replacing any prior dedup pass.
        Keeps resolution ('identity') decisions; clears the dedup tiers."""
        self.conn.execute("DELETE FROM issues")
        self.conn.execute("DELETE FROM merge_decisions WHERE tier <> 'identity'")
        if issues:
            self.conn.executemany(
                "INSERT INTO issues (issue_id, doc) VALUES (?, ?)",
                [(i.issue_id, json.dumps(i.model_dump(mode="json"))) for i in issues],
            )
        self._insert_decisions(decisions)

    def read_issue(self, issue_id: str) -> Issue | None:
        row = self.conn.execute("SELECT doc FROM issues WHERE issue_id = ?", [issue_id]).fetchone()
        return Issue.model_validate_json(row[0]) if row else None

    def count_issues(self) -> int:
        return self._scalar_int("SELECT count(*) FROM issues")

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
            # Phase 3 tail — order matches _FINDING_PHASE3_COLUMNS.
            f.description,
            f.cvss_vector,
            f.repo,
            f.file_path,
            f.line_start,
            f.line_end,
            f.snippet_hash,
            f.rule_id,
            f.rule_family,
            json.dumps(f.mitre_techniques),
            f.control_id,
            f.resource,
        ]
