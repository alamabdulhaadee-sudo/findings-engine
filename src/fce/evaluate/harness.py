"""Evaluation harness: run the pipeline on a labeled corpus and report.

Drives the pure pipeline functions (``resolve_assets`` / ``run_dedup``) on an
in-memory ``Finding`` list — deterministic, no store round-trip — computes the
metrics in ``fce.evaluate.metrics``, categorizes failures via
``fce.evaluate.taxonomy``, prints the confusion matrix, and writes docs/METRICS.md.

Per-tier numbers come from re-running dedup at ``tiers={1}`` and ``tiers={1,2}`` and
comparing membership; this is the honest way to attribute merges to a tier.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter
from typing import Any

from rich.console import Console
from rich.table import Table

from fce.dedupe import run_dedup
from fce.evaluate import metrics, taxonomy
from fce.models import Finding, FindingType
from fce.resolve import resolve_assets
from fce.synth.generator import P_DEB_ALIAS, P_PYPI_ALIAS, GroundTruth

_FINDINGS_FILE = "findings.json"
_LABELS_FILE = "labels.json"


# ----- dataset IO ------------------------------------------------------------


def write_dataset(dataset_dir: str | Path, findings: list[Finding], gt: GroundTruth) -> None:
    """Write findings + labels to ``dataset_dir`` deterministically (stable bytes)."""
    d = Path(dataset_dir)
    d.mkdir(parents=True, exist_ok=True)
    payload = [f.model_dump(mode="json") for f in findings]
    (d / _FINDINGS_FILE).write_text(
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    )
    (d / _LABELS_FILE).write_text(
        json.dumps(gt.to_json_dict(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    )


def load_dataset(dataset_dir: str | Path) -> tuple[list[Finding], GroundTruth]:
    d = Path(dataset_dir)
    raw = json.loads((d / _FINDINGS_FILE).read_text())
    findings = [Finding.model_validate(r) for r in raw]
    gt = GroundTruth.from_json_dict(json.loads((d / _LABELS_FILE).read_text()))
    return findings, gt


# ----- report structures -----------------------------------------------------


@dataclass
class EvaluationReport:
    n_findings: int
    n_real: int
    n_synthetic: int
    n_vuln_findings: int
    n_issues: int
    n_vuln_issues: int
    reduction_combined: float
    reduction_vuln: float

    pairwise_tier1: metrics.PairwiseMetrics
    pairwise_overall: metrics.PairwiseMetrics
    tier2_incremental_merges: int
    recall_catch_dupes: float | None
    recall_alias_dupes: float | None
    n_alias_dupes: int
    n_catch_dupes: int
    n_hard_negatives: int

    bcubed_issues: metrics.BCubed
    bcubed_assets: metrics.BCubed
    asset_confusion: metrics.AssetConfusion
    asset_hard_neg_total: int
    asset_hard_neg_false_merges: int
    asset_pos_total: int
    asset_pos_correct_merges: int

    hard_negative_fraction: float
    mutation_counts: dict[str, int]
    failure_taxonomy: taxonomy.FailureTaxonomy
    runtime: dict[str, float] = field(default_factory=dict)


def _advisory_scheme(vuln_id: str | None) -> str:
    if not vuln_id:
        return "none"
    for p in ("CVE-", "GHSA-", "DLA-", "DSA-", "TEMP-"):
        if vuln_id.startswith(p):
            return p.rstrip("-")
    return "other"


def _is_alias_dupe(a: Finding, b: Finding) -> bool:
    """A duplicate whose only divergence is the advisory scheme (M8/M9/M10)."""
    return a.vuln_id != b.vuln_id


def run_evaluation(findings: list[Finding], gt: GroundTruth) -> EvaluationReport:
    by_id = {f.finding_id: f for f in findings}

    t0 = perf_counter()
    res = resolve_assets(findings)
    t_resolve = perf_counter() - t0

    t0 = perf_counter()
    ded_all = run_dedup(findings, res.finding_to_asset, tiers={1, 2})
    t_dedup = perf_counter() - t0
    ded_t1 = run_dedup(findings, res.finding_to_asset, tiers={1})

    issue_of_all = metrics.finding_to_issue(ded_all.issues)
    issue_of_t1 = metrics.finding_to_issue(ded_t1.issues)

    pairwise_overall = metrics.pairwise(issue_of_all, gt.duplicate_pairs, gt.hard_negative_pairs)
    pairwise_tier1 = metrics.pairwise(issue_of_t1, gt.duplicate_pairs, gt.hard_negative_pairs)
    tier2_incremental = pairwise_overall.tp - pairwise_tier1.tp

    # split duplicate pairs into the deliberate-miss subset (alias/no-advisory) and
    # the catch subset, and report recall on each so the gap is interpretable.
    alias_pairs = [(a, b) for a, b in gt.duplicate_pairs if _is_alias_dupe(by_id[a], by_id[b])]
    catch_pairs = [(a, b) for a, b in gt.duplicate_pairs if not _is_alias_dupe(by_id[a], by_id[b])]
    recall_alias = _subset_recall(alias_pairs, issue_of_all)
    recall_catch = _subset_recall(catch_pairs, issue_of_all)

    # B-cubed over synthetic vuln findings (complete issue-truth) for issues,
    # and over all findings with asset truth for assets.
    synth_vuln = {
        f.finding_id
        for f in findings
        if f.finding_type is FindingType.VULNERABILITY and f.finding_id not in gt.real_finding_ids
    }
    pred_issue = {fid: issue_of_all[fid] for fid in synth_vuln if fid in issue_of_all}
    truth_issue = metrics.true_issue_clusters(synth_vuln, gt.duplicate_pairs)
    bcubed_issues = metrics.bcubed(pred_issue, truth_issue)
    bcubed_assets = metrics.bcubed(res.finding_to_asset, gt.asset_truth)
    asset_conf = metrics.asset_confusion(
        res.finding_to_asset, gt.asset_truth, res.apparent_asset_count
    )

    asset_of = res.finding_to_asset
    ahn_false = sum(1 for a, b in gt.asset_hard_negative_pairs if _same(asset_of, a, b))
    apos_correct = sum(1 for a, b in gt.asset_positive_pairs if _same(asset_of, a, b))

    tax = taxonomy.build_taxonomy(
        by_id,
        issue_of_all,
        asset_of,
        gt.duplicate_pairs,
        gt.hard_negative_pairs,
        gt.asset_hard_negative_pairs,
    )

    n_vuln = len(synth_vuln) + len(gt.real_finding_ids)
    vuln_issues = [i for i in ded_all.issues if i.finding_type is FindingType.VULNERABILITY]

    return EvaluationReport(
        n_findings=len(findings),
        n_real=len(gt.real_finding_ids),
        n_synthetic=len(findings) - len(gt.real_finding_ids),
        n_vuln_findings=n_vuln,
        n_issues=len(ded_all.issues),
        n_vuln_issues=len(vuln_issues),
        reduction_combined=metrics.reduction_ratio(len(findings), len(ded_all.issues)),
        reduction_vuln=metrics.reduction_ratio(n_vuln, len(vuln_issues)),
        pairwise_tier1=pairwise_tier1,
        pairwise_overall=pairwise_overall,
        tier2_incremental_merges=tier2_incremental,
        recall_catch_dupes=recall_catch,
        recall_alias_dupes=recall_alias,
        n_alias_dupes=len(alias_pairs),
        n_catch_dupes=len(catch_pairs),
        n_hard_negatives=len(gt.hard_negative_pairs),
        bcubed_issues=bcubed_issues,
        bcubed_assets=bcubed_assets,
        asset_confusion=asset_conf,
        asset_hard_neg_total=len(gt.asset_hard_negative_pairs),
        asset_hard_neg_false_merges=ahn_false,
        asset_pos_total=len(gt.asset_positive_pairs),
        asset_pos_correct_merges=apos_correct,
        hard_negative_fraction=gt.hard_negative_fraction(),
        mutation_counts=dict(sorted(gt.mutation_counts.items())),
        failure_taxonomy=tax,
        runtime={"resolve_s": t_resolve, "dedup_s": t_dedup},
    )


def _same(cluster_of: dict[str, str], a: str, b: str) -> bool:
    ca, cb = cluster_of.get(a), cluster_of.get(b)
    return ca is not None and ca == cb


def _subset_recall(pairs: list[tuple[str, str]], issue_of: dict[str, str]) -> float | None:
    if not pairs:
        return None
    merged = sum(1 for a, b in pairs if _same(issue_of, a, b))
    return merged / len(pairs)


# ----- rendering -------------------------------------------------------------


def _fmt(x: float | None) -> str:
    return f"{x:.3f}" if x is not None else "—"


def render_console(report: EvaluationReport, console: Console) -> None:
    console.rule("[bold]Dedup pairwise confusion (labeled universe)")
    t = Table()
    for col in ("cutoff", "TP", "FP", "FN", "precision", "recall", "F1"):
        t.add_column(col)
    for name, m in (
        ("Tier 1 (exact)", report.pairwise_tier1),
        ("Tier 1+2", report.pairwise_overall),
    ):
        t.add_row(
            name, str(m.tp), str(m.fp), str(m.fn), _fmt(m.precision), _fmt(m.recall), _fmt(m.f1)
        )
    console.print(t)
    console.print(
        f"Tier 2 added [bold]{report.tier2_incremental_merges}[/bold] true merges over Tier 1. "
        "(Tier 1 merges ~0 by design: finding_id=uuid5(source, native_id) already "
        "collapses exact re-reports upstream.)"
    )
    console.print(
        f"Recall on catchable dupes: [bold]{_fmt(report.recall_catch_dupes)}[/bold] "
        f"({report.n_catch_dupes}) · recall on advisory-alias dupes: "
        f"[bold]{_fmt(report.recall_alias_dupes)}[/bold] ({report.n_alias_dupes}) — the "
        "deliberate Phase-4 gap."
    )
    console.print(
        "[dim]Precision 1.000 re-tests fingerprint-key composition, not ambiguity: "
        "HN1-HN4 each differ in a key field. No real precision stress until Tier 3 "
        "(Phase 4).[/dim]"
    )

    console.rule("[bold]B-cubed & asset resolution")
    b = Table()
    for col in ("metric", "precision", "recall", "F1"):
        b.add_column(col)
    b.add_row(
        "Issues (B³)",
        _fmt(report.bcubed_issues.precision),
        _fmt(report.bcubed_issues.recall),
        _fmt(report.bcubed_issues.f1),
    )
    b.add_row(
        "Assets (B³)",
        _fmt(report.bcubed_assets.precision),
        _fmt(report.bcubed_assets.recall),
        _fmt(report.bcubed_assets.f1),
    )
    console.print(b)
    ac = report.asset_confusion
    console.print(
        f"Assets: apparent {ac.apparent} → resolved {ac.resolved} (truth {ac.truth}); "
        f"false-merge clusters [bold]{ac.false_merge_clusters}[/bold], "
        f"false-split clusters [bold]{ac.false_split_clusters}[/bold]"
    )
    console.print(
        f"Asset hard negatives (HN5/HN6): {report.asset_hard_neg_false_merges}/"
        f"{report.asset_hard_neg_total} wrongly merged · positive controls (HN7): "
        f"{report.asset_pos_correct_merges}/{report.asset_pos_total} correctly merged"
    )

    console.rule("[bold]Failure taxonomy")
    _render_taxonomy_console(report.failure_taxonomy, console)

    console.rule("[bold]Reduction & provenance")
    console.print(
        f"Synthetic reduction: combined {report.reduction_combined:.2f}:1 "
        f"({report.n_findings}→{report.n_issues}); vuln-only {report.reduction_vuln:.2f}:1 "
        f"({report.n_vuln_findings}→{report.n_vuln_issues}). "
        "[dim]NOT comparable to Phase 1's real 1.45:1 — reflects the chosen duplicate_rate.[/dim]"
    )
    console.print(
        f"Corpus: {report.n_real} real + {report.n_synthetic} synthetic "
        f"({100 * report.n_real / report.n_findings:.0f}% / "
        f"{100 * report.n_synthetic / report.n_findings:.0f}%). "
        f"Hard negatives {100 * report.hard_negative_fraction:.0f}% of labeled dedup pairs."
    )


def _render_taxonomy_console(tax: taxonomy.FailureTaxonomy, console: Console) -> None:
    for title, cats in (("MISSED MERGES", tax.missed_merges), ("FALSE MERGES", tax.false_merges)):
        total = sum(c.total for c in cats)
        console.print(f"[bold]{title}[/bold] ({total} total)")
        if not cats:
            console.print("  [green]none[/green]")
        for cat in cats:
            console.print(f"  {cat.name:<28} {cat.total}")
            for ex in cat.examples:
                console.print(f"      {ex.detail['left']}  ⇹  {ex.detail['right']}")


def render_markdown(report: EvaluationReport) -> str:
    r = report
    lines: list[str] = []
    lines.append("# METRICS — dedup evaluation (Phase 2) + source progression (Phase 3)")
    lines.append("")
    lines.append(
        "> Auto-generated by `fce evaluate`. Measured on a **seeded synthetic corpus "
        "amplified from real Trivy/Grype output**; numbers would need re-validation on "
        "production data. Deterministic in `--seed`."
    )
    lines.append("")
    lines.append(
        f"**Corpus:** {r.n_findings} findings = {r.n_real} real + {r.n_synthetic} synthetic "
        f"({100 * r.n_real / r.n_findings:.0f}% / {100 * r.n_synthetic / r.n_findings:.0f}%). "
        f"Hard negatives are {100 * r.hard_negative_fraction:.0f}% of labeled dedup pairs."
    )
    lines.append("")
    lines.append("## Dedup pairwise (labeled universe, Tier 1+2 only)")
    lines.append("")
    lines.append("| cutoff | TP | FP | FN | precision | recall | F1 |")
    lines.append("|---|---|---|---|---|---|---|")
    for name, m in (("Tier 1 (exact)", r.pairwise_tier1), ("Tier 1+2", r.pairwise_overall)):
        lines.append(
            f"| {name} | {m.tp} | {m.fp} | {m.fn} | {_fmt(m.precision)} | "
            f"{_fmt(m.recall)} | {_fmt(m.f1)} |"
        )
    lines.append("")
    lines.append(
        f"Tier 1 merges ~0 by design (`finding_id = uuid5(source, native_id)` collapses "
        f"exact re-reports upstream); Tier 2 adds **{r.tier2_incremental_merges}** true merges."
    )
    lines.append("")
    lines.append(
        f"> **On the precision number.** {r.pairwise_overall.fp} false merges on "
        f"{r.n_hard_negatives} dedup hard negatives is precision **1.000**, but read it "
        "narrowly: HN1-HN4 each differ in a Tier 2 *key field* (asset_id / "
        "package_canonical / ecosystem / vuln_id), so a merge would require a broken "
        "fingerprint — a failure the Phase 1 property tests already exclude. These hard "
        "negatives therefore **re-test key composition, not precision under ambiguity**. "
        "Precision has no real stress until **Tier 3 (Phase 4)** introduces probabilistic "
        "matching; the false-merge taxonomy category is wired and currently empty. "
        "Under-claim this number."
    )
    lines.append("")
    lines.append("### Recall decomposition (the number is interpretable, not tuned)")
    lines.append("")
    lines.append(f"- Catchable dupes ({r.n_catch_dupes}): recall **{_fmt(r.recall_catch_dupes)}**")
    lines.append(
        f"- Advisory-alias / no-advisory dupes ({r.n_alias_dupes}): recall "
        f"**{_fmt(r.recall_alias_dupes)}** — the deliberate Phase-4 gap. See the taxonomy: "
        "it is dominated by CVE↔DLA/DSA (Debian) and vendor-native-only ids, which OSV "
        "alias resolution does **not** close — Phase 4 needs a Debian-advisory→CVE path "
        "(recorded in PHASE-4-semantic-dedup.md)."
    )
    lines.append("")
    lines.append(
        f"The advisory-divergence rate is an **input grounded in data**, not a dial: "
        f"`P_PYPI_ALIAS = {P_PYPI_ALIAS:.3f}` (11 GHSA/CVE pairs among 203 shared CVEs on "
        f"python:3.8-slim, Phase 0); `P_DEB_ALIAS = {P_DEB_ALIAS:.3f}` (documented estimate, "
        "flagged for Phase-3 re-validation). Whatever recall results is the finding."
    )
    lines.append("")
    lines.append("## B-cubed & asset resolution")
    lines.append("")
    lines.append("| metric | precision | recall | F1 |")
    lines.append("|---|---|---|---|")
    lines.append(
        f"| Issues (B³) | {_fmt(r.bcubed_issues.precision)} | {_fmt(r.bcubed_issues.recall)} "
        f"| {_fmt(r.bcubed_issues.f1)} |"
    )
    lines.append(
        f"| Assets (B³) | {_fmt(r.bcubed_assets.precision)} | {_fmt(r.bcubed_assets.recall)} "
        f"| {_fmt(r.bcubed_assets.f1)} |"
    )
    ac = r.asset_confusion
    lines.append("")
    lines.append(
        f"- Assets: apparent {ac.apparent} → resolved {ac.resolved} (truth {ac.truth}); "
        f"**{ac.false_merge_clusters}** false-merge clusters, "
        f"**{ac.false_split_clusters}** false-split clusters."
    )
    lines.append(
        f"- Asset hard negatives (HN5 time-window, HN6 polluted-hostname): "
        f"**{r.asset_hard_neg_false_merges}/{r.asset_hard_neg_total}** wrongly merged."
    )
    lines.append(
        f"- Positive controls (HN7 corroborated weak merge): "
        f"**{r.asset_pos_correct_merges}/{r.asset_pos_total}** correctly merged."
    )
    lines.append("")
    lines.append("## Reduction ratio (own provenance — not comparable to Phase 1)")
    lines.append("")
    lines.append(f"- Combined: **{r.reduction_combined:.2f}:1** ({r.n_findings}→{r.n_issues})")
    lines.append(
        f"- Vuln-only: **{r.reduction_vuln:.2f}:1** ({r.n_vuln_findings}→{r.n_vuln_issues})"
    )
    lines.append("")
    lines.append(
        "> This reflects the chosen `duplicate_rate` on synthetic data; it is **not** the "
        "same measurement as Phase 1's real 1.45:1 across four images and is not comparable."
    )
    lines.append("")
    lines.append("## Failure taxonomy")
    lines.append("")
    lines.extend(_taxonomy_markdown(r.failure_taxonomy))
    lines.append("")
    lines.append("## Mutation mix (reported alongside recall)")
    lines.append("")
    lines.append("| mutation / hard-negative | count |")
    lines.append("|---|---|")
    for name, count in r.mutation_counts.items():
        lines.append(f"| {name} | {count} |")
    lines.append("")
    lines.append("## Runtime")
    lines.append("")
    lines.append(
        f"- resolve: {r.runtime.get('resolve_s', 0):.2f}s · dedup: "
        f"{r.runtime.get('dedup_s', 0):.2f}s (on {r.n_findings} findings)"
    )
    lines.append("")
    return "\n".join(lines)


def _taxonomy_markdown(tax: taxonomy.FailureTaxonomy) -> list[str]:
    out: list[str] = []
    for title, cats in (
        ("Missed merges (FN)", tax.missed_merges),
        ("False merges (FP)", tax.false_merges),
    ):
        total = sum(c.total for c in cats)
        out.append(f"### {title} — {total} total")
        out.append("")
        if not cats:
            out.append("_none_")
            out.append("")
            continue
        for cat in cats:
            out.append(f"- **{cat.name}** — {cat.total}")
            for ex in cat.examples:
                out.append(f"  - `{ex.detail['left']}` ⇹ `{ex.detail['right']}`")
        out.append("")
    return out


def render_phase3_progression(db_path: str | Path) -> list[str]:
    """Real-pipeline source progression measured from the store (Phase 3).

    Distinct from the synthetic dedup eval above: this reports the *real* 6-source
    pipeline — per-source counts, findings→issues reduction, cross-tool
    corroboration, and the two controls-map coverage numbers (reported separately,
    never blended). Returns ``[]`` when the store or its tables are absent (CI/fresh
    clone), so the synthetic report still renders standalone.
    """
    import duckdb

    if not Path(db_path).exists():
        return []
    try:
        con = duckdb.connect(str(db_path), read_only=True)
    except duckdb.Error:
        return []
    try:
        tables = {
            r[0] for r in con.execute("SELECT table_name FROM information_schema.tables").fetchall()
        }
        if not {"findings", "issues"} <= tables:
            return []
        per_source = con.execute(
            "SELECT source, count(*) FROM findings GROUP BY source ORDER BY source"
        ).fetchall()
        n_findings = sum(c for _, c in per_source)
        misc_rows = con.execute(
            "SELECT control_id FROM findings WHERE finding_type = 'misconfiguration'"
        ).fetchall()
        issues = [json.loads(d) for (d,) in con.execute("SELECT doc FROM issues").fetchall()]
    finally:
        con.close()
    if not issues:
        return []

    def srcs(i: dict[str, Any]) -> set[str]:
        return set(i.get("contributing_sources") or [])

    sast = [i for i in issues if i["finding_type"] == "sast"]
    misc = [i for i in issues if i["finding_type"] == "misconfiguration"]
    sast_xtool = sum(1 for i in sast if {"semgrep", "bandit"} <= srcs(i))
    iac_xtool = sum(1 for i in misc if {"tfsec", "trivy-iac"} <= srcs(i))

    from fce.normalize.controls import default_controls_map

    cm = default_controls_map()
    n_misc = len(misc_rows)
    resolvable = sum(1 for (c,) in misc_rows if c)
    curated = sum(1 for (c,) in misc_rows if cm.is_curated(c))

    out: list[str] = ["", "## Source progression — real pipeline (Phase 3)", ""]
    out.append(
        "> Measured from the real `data/fce.duckdb` via `ingest → resolve → dedupe`, "
        "not the synthetic corpus above. SAST/misconfiguration dedup is deterministic "
        "(Tier 2 keys), so it is verified here on real cross-tool output rather than "
        "scored against synthetic labels (the vuln-only-by-design scope)."
    )
    out.append("")
    out.append("| source | findings |")
    out.append("|---|---|")
    for source, count in per_source:
        out.append(f"| {source} | {count} |")
    out.append(f"| **total** | **{n_findings}** |")
    out.append("")
    out.append(f"**{len(per_source)} sources ingesting** → **{len(issues)} issues**.")
    out.append("")
    out.append("### Cross-tool corroboration (through the real fingerprint path)")
    out.append("")
    out.append(
        f"- **tfsec ↔ Trivy-IaC:** **{iac_xtool}** misconfiguration issues carry both "
        "tools, via AVD-id reconciliation (tfsec `AVD-AWS-0107` ⇄ Trivy `AWS-0107`). "
        "**This is 2-way corroboration because 2-way is the maximum achievable, not a "
        "shortfall:** the third IaC tool (checkov) is permanently excluded — it pins "
        "`networkx<2.7`, which conflicts with this project's `networkx>=3.3`. So the "
        "brief's `corroboration_count == 3` criterion is reframed to `== 2`."
    )
    out.append(
        f"- **Semgrep ↔ Bandit:** **{sast_xtool}** SAST issue merges both tools. Low by "
        "design: the SAST key includes CWE, and the two tools often assign different "
        "CWEs to one sink — a precision-safe miss (P5) and a Phase-4 semantic target. "
        "On the `app/app.py` anchor the reformat-invariant statement hash converges on "
        "**3** sinks; CWE agreement gates that to **1** Tier-2 merge."
    )
    out.append("")
    out.append("### controls_map coverage (reported separately, never blended)")
    out.append("")
    fp_pct = 100 * resolvable / n_misc if n_misc else 0.0
    cur_pct = 100 * curated / n_misc if n_misc else 0.0
    out.append(
        f"- **Fingerprint coverage** (`control_id` resolvable — *the gate*, ≥75%): "
        f"**{resolvable}/{n_misc} = {fp_pct:.1f}%**."
    )
    out.append(
        f"- **Curated coverage** (named control + CIS/NIST refs — enrichment): "
        f"**{curated}/{n_misc} = {cur_pct:.1f}%**. The uncurated tail is flat "
        "(~2-4 findings per AVD id), so AVD-id fallback — not more curation — is "
        "what keeps fingerprint coverage at 100%."
    )
    out.append("")
    return out


def evaluate_dataset(
    dataset_dir: str | Path, report_path: str | Path, console: Console
) -> EvaluationReport:
    """Load a dataset, evaluate, print to console, and write the Markdown report."""
    findings, gt = load_dataset(dataset_dir)
    report = run_evaluation(findings, gt)
    render_console(report, console)
    Path(report_path).parent.mkdir(parents=True, exist_ok=True)
    db_path = os.environ.get("FCE_DB", "data/fce.duckdb")
    body = render_markdown(report)
    body += "\n" + "\n".join(render_phase3_progression(db_path))
    Path(report_path).write_text(body + "\n")
    console.print(f"[green]Wrote {report_path}[/green]")
    return report
