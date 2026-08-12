"""Phase 0 ingest measurements — pure functions over finding rows.

Reproduces, with our own parser, the Trivy/Grype baseline that was first measured
by hand with jq (docs/normalization-notes.md): distinct vulnerabilities per source,
cross-source overlap, and the 1:1-group package-name agreement. Kept pure and
row-based so `fce stats` and the acceptance test share one implementation.

A "row" is a dict from ``DuckDBStore.finding_stat_rows()`` with keys: source,
asset_ref, vuln_id, is_cve, package_ecosystem, package_name, installed_version.
"""

from collections import defaultdict
from typing import Any

Row = dict[str, Any]


def _by_source_asset(rows: list[Row]) -> dict[tuple[str, str], set[str]]:
    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in rows:
        if r["vuln_id"] is not None:
            out[(r["source"], r["asset_ref"])].add(r["vuln_id"])
    return out


def asset_overlap(
    rows: list[Row], asset_ref: str, left: str = "trivy", right: str = "grype"
) -> dict[str, int]:
    """Per-asset distinct-vuln counts and their overlap between two sources."""
    by = _by_source_asset(rows)
    lhs = by.get((left, asset_ref), set())
    rhs = by.get((right, asset_ref), set())
    return {
        "left": len(lhs),
        "right": len(rhs),
        "shared": len(lhs & rhs),
        "left_only": len(lhs - rhs),
        "right_only": len(rhs - lhs),
    }


def assets_scanned_by_both(rows: list[Row], left: str = "trivy", right: str = "grype") -> list[str]:
    by = _by_source_asset(rows)
    left_assets = {a for (s, a) in by if s == left}
    right_assets = {a for (s, a) in by if s == right}
    return sorted(left_assets & right_assets)


def one_to_one_agreement(
    rows: list[Row], left: str = "trivy", right: str = "grype"
) -> tuple[int, list[tuple[tuple[str, str, str], set[str], set[str]]]]:
    """The 1:1-cardinality name-agreement measurement.

    Group by (source, asset, vuln_id, installed_version) -> set of canonical package
    names. Compare only keys where BOTH sources report exactly one package (so no
    cross-product is possible). Returns (comparable_group_count, mismatches).
    """
    grouped: dict[tuple[str, str, str, str], set[str]] = defaultdict(set)
    for r in rows:
        if r["package_name"] is None or r["vuln_id"] is None:
            continue
        key = (
            str(r["source"]),
            str(r["asset_ref"]),
            str(r["vuln_id"]),
            str(r["installed_version"]),
        )
        grouped[key].add(str(r["package_name"]))

    by_key: dict[tuple[str, str, str], dict[str, set[str]]] = defaultdict(dict)
    for (source, asset, vid, ver), pkgs in grouped.items():
        by_key[(asset, vid, ver)][source] = pkgs

    comparable = 0
    mismatches: list[tuple[tuple[str, str, str], set[str], set[str]]] = []
    for group_key, per_source in by_key.items():
        lpk, rpk = per_source.get(left), per_source.get(right)
        if lpk is None or rpk is None or len(lpk) != 1 or len(rpk) != 1:
            continue
        comparable += 1
        if next(iter(lpk)) != next(iter(rpk)):
            mismatches.append((group_key, lpk, rpk))
    return comparable, mismatches
