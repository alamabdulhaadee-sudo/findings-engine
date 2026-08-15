"""Tests for the evaluation metrics and harness (Phase 2)."""

from __future__ import annotations

from fce.dedupe import run_dedup
from fce.evaluate import metrics
from fce.evaluate.harness import load_dataset, run_evaluation, write_dataset
from fce.resolve import resolve_assets
from fce.store.duckdb_store import DuckDBStore
from fce.synth import generate

# ----- pairwise --------------------------------------------------------------


def test_pairwise_arithmetic() -> None:
    # a,b share issue I1 (a true dupe -> TP); c,d share issue I2 (a hard neg -> FP);
    # e,f are in different issues (a missed dupe -> FN).
    cluster_of = {"a": "I1", "b": "I1", "c": "I2", "d": "I2", "e": "I3", "f": "I4"}
    dup = {("a", "b"), ("e", "f")}
    hn = {("c", "d")}
    m = metrics.pairwise(cluster_of, dup, hn)
    assert (m.tp, m.fp, m.fn) == (1, 1, 1)
    assert m.precision == 0.5
    assert m.recall == 0.5
    assert m.f1 == 0.5


def test_pairwise_no_predictions_precision_none() -> None:
    cluster_of = {"a": "I1", "b": "I2"}  # nothing merged
    m = metrics.pairwise(cluster_of, {("a", "b")}, set())
    assert m.tp == 0 and m.fn == 1
    assert m.precision is None  # tp+fp == 0
    assert m.recall == 0.0


# ----- B-cubed ---------------------------------------------------------------


def test_bcubed_perfect() -> None:
    pred = {"a": "1", "b": "1", "c": "2"}
    truth = {"a": "x", "b": "x", "c": "y"}
    b = metrics.bcubed(pred, truth)
    assert b.precision == 1.0 and b.recall == 1.0


def test_bcubed_all_singletons() -> None:
    pred = {"a": "1", "b": "2", "c": "3"}
    truth = {"a": "x", "b": "y", "c": "z"}
    b = metrics.bcubed(pred, truth)
    assert b.precision == 1.0 and b.recall == 1.0


def test_bcubed_over_merge_hurts_precision_not_recall() -> None:
    # predicts one big cluster; truth has two -> precision < 1, recall == 1
    pred = {"a": "1", "b": "1", "c": "1", "d": "1"}
    truth = {"a": "x", "b": "x", "c": "y", "d": "y"}
    b = metrics.bcubed(pred, truth)
    assert b.recall == 1.0
    assert b.precision < 1.0


def test_bcubed_over_split_hurts_recall_not_precision() -> None:
    pred = {"a": "1", "b": "2", "c": "3", "d": "4"}
    truth = {"a": "x", "b": "x", "c": "y", "d": "y"}
    b = metrics.bcubed(pred, truth)
    assert b.precision == 1.0
    assert b.recall < 1.0


# ----- true clusters & asset confusion --------------------------------------


def test_true_issue_clusters_transitive() -> None:
    ids = {"a", "b", "c", "d"}
    pairs = {("a", "b"), ("b", "c")}  # a-b-c one cluster, d singleton
    clusters = metrics.true_issue_clusters(ids, pairs)
    assert clusters["a"] == clusters["b"] == clusters["c"]
    assert clusters["d"] != clusters["a"]


def test_asset_confusion_counts() -> None:
    # p1 mixes truth x,y (false merge); truth z spread over p2,p3 (false split)
    pred = {"a": "p1", "b": "p1", "c": "p2", "d": "p3"}
    truth = {"a": "x", "b": "y", "c": "z", "d": "z"}
    ac = metrics.asset_confusion(pred, truth, apparent=10)
    assert ac.false_merge_clusters == 1
    assert ac.false_split_clusters == 1
    assert ac.apparent == 10


# ----- harness end-to-end ----------------------------------------------------


def test_run_evaluation_precision_recall_bounds() -> None:
    findings, gt = generate(n_assets=80, n_findings=6000, seed=42)
    report = run_evaluation(findings, gt)
    # deterministic fingerprints must not false-merge
    assert report.pairwise_overall.precision == 1.0
    # recall reported, not asserted to a band; but the catch subset is total recall
    assert report.recall_catch_dupes == 1.0
    assert report.recall_alias_dupes == 0.0
    # Tier 1 merges nothing here (finding_id already collapses exact re-reports)
    assert report.pairwise_tier1.tp == 0
    assert report.tier2_incremental_merges == report.pairwise_overall.tp
    # asset guards hold
    assert report.asset_hard_neg_false_merges == 0
    assert report.asset_pos_correct_merges == report.asset_pos_total
    assert report.asset_confusion.false_merge_clusters == 0


def test_run_evaluation_is_reproducible() -> None:
    f1, g1 = generate(n_assets=60, n_findings=3000, seed=42)
    f2, g2 = generate(n_assets=60, n_findings=3000, seed=42)
    r1 = run_evaluation(f1, g1)
    r2 = run_evaluation(f2, g2)
    assert r1.pairwise_overall == r2.pairwise_overall
    assert r1.bcubed_issues == r2.bcubed_issues
    assert r1.bcubed_assets == r2.bcubed_assets
    assert r1.mutation_counts == r2.mutation_counts


def test_dataset_roundtrip(tmp_path) -> None:  # type: ignore[no-untyped-def]
    findings, gt = generate(n_assets=40, n_findings=1000, seed=5)
    write_dataset(tmp_path, findings, gt)
    loaded_f, loaded_gt = load_dataset(tmp_path)
    assert [f.finding_id for f in loaded_f] == [f.finding_id for f in findings]
    assert loaded_gt.to_json_dict() == gt.to_json_dict()


def _membership(issues: list) -> dict[str, str]:  # type: ignore[type-arg]
    return {fid: iss.issue_id for iss in issues for fid in iss.member_finding_ids}


def test_in_memory_eval_matches_full_duckdb_roundtrip(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """The harness scores in-memory; the real CLI goes through DuckDB persistence.

    This proves no reported metric could differ between them: it runs the SAME
    synthetic corpus through the full store path — upsert_findings → read_findings →
    resolve → replace_resolution → finding_asset_map → run_dedup, i.e. the exact
    persistence code (merge_decisions column order, JSON rehydration) that the
    Phase-1 incident hid in — and asserts identical issue membership and asset map.
    """
    findings, _ = generate(n_assets=60, n_findings=2500, seed=42)

    # in-memory path (what the harness does)
    res_mem = resolve_assets(findings)
    ded_mem = run_dedup(findings, res_mem.finding_to_asset, tiers={1, 2})

    # full store round-trip (what `fce resolve` + `fce dedupe` do)
    store = DuckDBStore(str(tmp_path / "parity.duckdb"))
    inserted, _, quarantined = store.upsert_findings(findings)
    assert inserted == len(findings) and quarantined == 0  # nothing lost at the boundary
    rf = store.read_findings()
    res_store = resolve_assets(rf)
    store.replace_resolution(res_store.assets, res_store.finding_to_asset, res_store.decisions)
    ded_store = run_dedup(rf, store.finding_asset_map(), tiers={1, 2})
    store.close()

    # issue_ids are fingerprint-derived, so equality of the whole map is exact parity
    assert _membership(ded_mem.issues) == _membership(ded_store.issues)
    assert res_mem.finding_to_asset == res_store.finding_to_asset
    assert res_mem.resolved_asset_count == res_store.resolved_asset_count
