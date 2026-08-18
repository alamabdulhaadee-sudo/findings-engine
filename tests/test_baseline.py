"""Acceptance gate: our parser reproduces the hand-measured jq baseline
(docs/normalization-notes.md) on the real scanner output.

Skipped when data/raw is absent (it is gitignored and too large to commit), so
this locks the numbers locally without breaking a fresh clone / CI. If these
numbers ever drift, the parser is wrong — do not adjust the targets to match.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fce.connectors import CONNECTORS, IngestContext
from fce.stats import asset_overlap, assets_scanned_by_both, one_to_one_agreement
from fce.store.duckdb_store import DuckDBStore

RAW = Path("data/raw")
IMAGES = ["python_3.8-slim", "node_14", "ubuntu_18.04"]
_HAVE_DATA = all((RAW / s / f"{i}.json").exists() for s in ("trivy", "grype") for i in IMAGES)
pytestmark = pytest.mark.skipif(not _HAVE_DATA, reason="real scanner data (data/raw) not present")


def _ingest_all(store: DuckDBStore) -> tuple[int, dict[tuple[str, str], object]]:
    total_new = 0
    outcomes: dict[tuple[str, str], object] = {}
    for source in ("trivy", "grype"):
        for img in IMAGES:
            payload = json.loads((RAW / source / f"{img}.json").read_text())
            ctx = IngestContext(target=img, scanned_at=datetime(2026, 8, 10, tzinfo=UTC))
            res = CONNECTORS[source].read(payload, ctx)
            new, _, _ = store.upsert_findings(res.findings)
            store.upsert_scan_outcome(res.outcome)
            total_new += new
            outcomes[(source, img)] = res.outcome
    return total_new, outcomes


def test_baseline_matches_jq_measurements() -> None:
    store = DuckDBStore(":memory:")
    _, outcomes = _ingest_all(store)
    rows = store.finding_stat_rows()

    python = next(a for a in assets_scanned_by_both(rows) if "1d52838a" in a)
    overlap = asset_overlap(rows, python)
    # 2026-08-17: data/raw was re-scanned 2026-08-15 (newer NVD/advisory DBs), so
    # the Aug-10 snapshot's (221, 264, 203) rose to (225, 271, 208). The PARSER is
    # unchanged and was re-verified against an independent distinct-vuln_id count on
    # the new files (225/271/208 exactly) — the drift is the data, not the parser,
    # so the ground-truth targets are updated, not hidden. See docs/STATE.md.
    assert (overlap["left"], overlap["right"], overlap["shared"]) == (225, 271, 208)

    comparable, mismatches = one_to_one_agreement(rows)
    assert comparable == 169  # python 123 + node 46 (was 166 on the Aug-10 snapshot)
    assert mismatches == []  # 100% name agreement — the invariant that must hold

    trivy_ubuntu = outcomes[("trivy", "ubuntu_18.04")]
    grype_ubuntu = outcomes[("grype", "ubuntu_18.04")]
    assert trivy_ubuntu.eosl is True  # type: ignore[attr-defined]
    assert trivy_ubuntu.coverage_trustworthy is False  # type: ignore[attr-defined]
    assert grype_ubuntu.coverage_trustworthy is True  # type: ignore[attr-defined]


def test_ingest_is_idempotent_on_real_data() -> None:
    store = DuckDBStore(":memory:")
    first, _ = _ingest_all(store)
    second, _ = _ingest_all(store)
    assert first > 0
    assert second == 0  # zero new rows on the second pass
