"""Command-line interface. Subcommands are implemented phase by phase."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from fce.connectors import CONNECTORS, IngestContext
from fce.stats import asset_overlap, assets_scanned_by_both, one_to_one_agreement
from fce.store.duckdb_store import DuckDBStore

app = typer.Typer(
    name="fce",
    help="Multi-source security findings correlation and prioritization engine.",
    no_args_is_help=True,
)
console = Console()

DB_PATH = os.environ.get("FCE_DB", "data/fce.duckdb")


@app.command()
def version() -> None:
    """Show version."""
    console.print("fce 0.1.0")


@app.command()
def ingest(
    source: str = typer.Option(..., "--source"),
    path: str = typer.Option(..., "--path"),
    repo_url: str | None = typer.Option(
        None,
        "--repo-url",
        help="Repo a SAST/IaC scan ran against; the STRONG repo_url identity claim "
        "that resolves tfsec and Trivy-IaC (and Semgrep/Bandit) to one asset.",
    ),
) -> None:
    """Ingest scanner output into the store. [Phase 0; SARIF/IaC sources Phase 3]

    Connectors read committed payloads (JSON/SARIF), so ``--path`` is inherently
    replay mode — the project runs with no credentials or network.
    """
    if source not in CONNECTORS:
        console.print(f"[red]Unknown source '{source}'. Known: {', '.join(CONNECTORS)}[/red]")
        raise typer.Exit(1)
    connector = CONNECTORS[source]
    target = Path(path)
    if target.is_dir():
        files = sorted(p for ext in ("*.json", "*.sarif") for p in target.glob(ext))
    else:
        files = [target]
    files = [f for f in files if f.is_file()]
    if not files:
        console.print(f"[yellow]No JSON/SARIF files found at {path}[/yellow]")
        raise typer.Exit(1)

    store = DuckDBStore(DB_PATH)
    tot_new = tot_same = tot_q = 0
    for fp in files:
        try:
            payload = json.loads(fp.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            console.print(f"[red]skip {fp.name}: {exc}[/red]")
            continue
        ctx = IngestContext(target=fp.stem, scanned_at=datetime.now(UTC), repo_url=repo_url)
        result = connector.read(payload, ctx)
        new, same, q = store.upsert_findings(result.findings)
        store.upsert_scan_outcome(result.outcome)
        for raw, reason in result.quarantined:
            store.add_quarantine(source, raw, reason)
        q += len(result.quarantined)
        tot_new, tot_same, tot_q = tot_new + new, tot_same + same, tot_q + q
        trust = "clean-if-empty" if result.outcome.coverage_trustworthy else "coverage NOT trusted"
        console.print(
            f"  {fp.name}: +{new} new, {same} unchanged, {q} quarantined "
            f"| {result.outcome.status.value} ({trust})"
        )
    console.print(
        f"[bold]{source}[/bold]: {tot_new} new, {tot_same} unchanged, {tot_q} quarantined "
        f"across {len(files)} file(s). Store now holds {store.count_findings()} findings."
    )
    store.close()


@app.command()
def stats() -> None:
    """Summarize what's currently in the store. [Phase 0]"""
    store = DuckDBStore(DB_PATH)
    rows = store.finding_stat_rows()
    outcomes = store.scan_outcome_rows()
    if not rows:
        console.print("[yellow]No findings in store. Run `fce ingest` first.[/yellow]")
        store.close()
        return

    per_source: dict[str, int] = defaultdict(int)
    vulns: dict[str, set[str]] = defaultdict(set)
    cves: dict[str, set[str]] = defaultdict(set)
    sev_buckets: dict[str, int] = defaultdict(int)
    for r in rows:
        per_source[r["source"]] += 1
        if r["vuln_id"] is not None:
            vulns[r["source"]].add(r["vuln_id"])
            if r["is_cve"]:
                cves[r["source"]].add(r["vuln_id"])
        sev_buckets[_bucket(r["severity_normalized"])] += 1

    by_source = Table(title="Findings by source")
    for col in ("source", "findings", "distinct vuln IDs", "of which CVE-format"):
        by_source.add_column(col)
    for src in sorted(per_source):
        by_source.add_row(src, str(per_source[src]), str(len(vulns[src])), str(len(cves[src])))
    console.print(by_source)
    console.print(
        "Severity: "
        + "  ".join(
            f"{b}={sev_buckets.get(b, 0)}" for b in ("critical", "high", "medium", "low", "info")
        )
    )

    # Scan coverage — absence of findings is only "clean" when coverage is trusted.
    labels = {(o["source"], o["asset_ref"]): o for o in outcomes}
    cov = Table(title="Scan coverage (zero findings != safe unless trusted)")
    for col in ("source", "OS", "status", "eosl", "coverage_trusted", "findings"):
        cov.add_column(col)
    for o in sorted(outcomes, key=lambda x: (x["asset_ref"], x["source"])):
        cov.add_row(
            o["source"],
            f"{o['os_family']} {o['os_name']}",
            o["status"],
            str(o["eosl"]),
            "[green]yes[/green]" if o["coverage_trustworthy"] else "[red]NO[/red]",
            str(o["finding_count"]),
        )
    console.print(cov)

    # Cross-source overlap per asset (the dedup opportunity) — reproduces the baseline.
    overlap = Table(title="Cross-source overlap per asset (trivy vs grype)")
    for col in ("asset", "trivy", "grype", "shared", "trivy-only", "grype-only"):
        overlap.add_column(col)
    for asset in assets_scanned_by_both(rows):
        o = asset_overlap(rows, asset)
        lbl = labels.get(("grype", asset)) or labels.get(("trivy", asset))
        name = f"{lbl['os_family']} {lbl['os_name']}" if lbl else asset[:19]
        overlap.add_row(
            name,
            str(o["left"]),
            str(o["right"]),
            str(o["shared"]),
            str(o["left_only"]),
            str(o["right_only"]),
        )
    console.print(overlap)

    comparable, mismatches = one_to_one_agreement(rows)
    agreement = 100.0 if comparable == 0 else 100.0 * (comparable - len(mismatches)) / comparable
    console.print(
        f"[bold]1:1 package-name agreement:[/bold] {comparable - len(mismatches)}/{comparable} "
        f"groups ({agreement:.1f}%), {len(mismatches)} mismatches."
    )
    for key, lpk, rpk in mismatches[:10]:
        console.print(f"  [red]mismatch[/red] {key}: trivy={lpk} grype={rpk}")
    console.print(f"Quarantined rows: {store.quarantine_count()}")
    store.close()


def _bucket(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 75:
        return "high"
    if score >= 50:
        return "medium"
    if score >= 25:
        return "low"
    return "info"


@app.command()
def resolve(report: bool = typer.Option(False, "--report")) -> None:
    """Resolve findings to canonical assets. [Phase 1]"""
    from fce.resolve import render_resolution_report, resolve_assets

    store = DuckDBStore(DB_PATH)
    findings = store.read_findings()
    if not findings:
        console.print("[yellow]No findings in store. Run `fce ingest` first.[/yellow]")
        store.close()
        raise typer.Exit(1)

    result = resolve_assets(findings)
    store.replace_resolution(result.assets, result.finding_to_asset, result.decisions)
    render_resolution_report(result, findings, console, full=report)
    store.close()


def _parse_tiers(tier: str) -> set[int]:
    if tier.strip().lower() == "all":
        return {1, 2}
    tiers = {int(t) for t in tier.split(",") if t.strip().isdigit()}
    tiers.add(1)  # Tier 1 (exact) always runs
    return tiers


@app.command()
def dedupe(
    tier: str = typer.Option("all", "--tier"),
    explain: str | None = typer.Option(None, "--explain"),
) -> None:
    """Collapse findings into issues. [Phase 1, extended in Phase 4]"""
    from fce.dedupe import render_dedup_report, run_dedup

    store = DuckDBStore(DB_PATH)

    if explain:
        _explain_issue(store, explain)
        store.close()
        return

    findings = store.read_findings()
    finding_to_asset = store.finding_asset_map()
    if not findings:
        console.print("[yellow]No findings in store. Run `fce ingest` first.[/yellow]")
        store.close()
        raise typer.Exit(1)
    if not finding_to_asset:
        console.print("[yellow]No asset graph. Run `fce resolve` before `fce dedupe`.[/yellow]")
        store.close()
        raise typer.Exit(1)

    result = run_dedup(findings, finding_to_asset, tiers=_parse_tiers(tier))
    store.replace_dedup(result.issues, result.decisions)
    render_dedup_report(result, store.asset_labels(), console)
    console.print(f"[green]{store.count_issues()} issues persisted.[/green]")
    store.close()


def _explain_issue(store: DuckDBStore, issue_id: str) -> None:
    """Print the merge evidence trail for one issue — 'why did these merge?'."""
    issue = store.read_issue(issue_id)
    if issue is None:
        console.print(f"[red]No issue '{issue_id}'.[/red] Run `fce dedupe` first, or check the id.")
        raise typer.Exit(1)
    console.print(f"[bold]{issue.issue_id}[/bold]  ({issue.finding_type.value})")
    console.print(f"  title:        {issue.canonical_title}")
    console.print(f"  asset:        {issue.asset_id}")
    console.print(f"  fingerprint:  {issue.fingerprint}")
    console.print(
        f"  sources:      {', '.join(issue.contributing_sources)} "
        f"(corroboration {issue.corroboration_count})"
    )
    console.print(f"  members:      {len(issue.member_finding_ids)} finding(s)")
    for fid in issue.member_finding_ids:
        console.print(f"    - {fid}")
    if not issue.merge_decisions:
        console.print("  [dim]singleton issue — no fingerprint merge occurred.[/dim]")
    for d in issue.merge_decisions:
        console.print(f"  merge decision [{d.tier}] confidence={d.confidence}:")
        for key, value in d.evidence.items():
            console.print(f"    {key}: {value}")


@app.command()
def synth(
    assets: int = typer.Option(500, "--assets"),
    findings: int = typer.Option(20000, "--findings"),
    seed: int = typer.Option(42, "--seed"),
    out: str = typer.Option("data/synthetic/", "--out"),
) -> None:
    """Generate labeled synthetic findings. [Phase 2]

    Real Trivy/Grype findings already in the store are used as templates AND kept
    in the corpus (synthetic never replaces real). Output is deterministic in
    ``--seed``: re-running writes byte-identical files.
    """
    from fce.evaluate import write_dataset
    from fce.synth import generate

    store = DuckDBStore(DB_PATH)
    try:
        real = store.read_findings()
    finally:
        store.close()

    corpus, gt = generate(real, n_assets=assets, n_findings=findings, seed=seed)
    write_dataset(out, corpus, gt)
    console.print(
        f"[bold]synth[/bold]: wrote {len(corpus)} findings "
        f"({len(gt.real_finding_ids)} real + {len(corpus) - len(gt.real_finding_ids)} synthetic) "
        f"and labels to {out}"
    )
    console.print(
        f"  labeled pairs: {len(gt.duplicate_pairs)} duplicates, "
        f"{len(gt.hard_negative_pairs)} dedup hard-negatives "
        f"({100 * gt.hard_negative_fraction():.0f}% of dedup pairs), "
        f"{len(gt.asset_hard_negative_pairs)} asset hard-negatives, "
        f"{len(gt.asset_positive_pairs)} positive controls."
    )


@app.command()
def evaluate(
    dataset: str = typer.Option("data/synthetic/", "--dataset"),
    report: str = typer.Option("docs/METRICS.md", "--report"),
) -> None:
    """Measure accuracy against labeled ground truth. [Phase 2]"""
    from fce.evaluate import evaluate_dataset

    ds = Path(dataset)
    if not (ds / "findings.json").exists():
        console.print(f"[yellow]No dataset at {dataset}. Run `fce synth` first.[/yellow]")
        raise typer.Exit(1)
    evaluate_dataset(dataset, report, console)


@app.command()
def correlate(top: int = typer.Option(20, "--top")) -> None:
    """Group issues into remediation actions. [Phase 5]"""
    raise NotImplementedError("Phase 5")


@app.command()
def enrich(intel: str = typer.Option("epss,kev", "--intel")) -> None:
    """Refresh the threat intelligence cache. [Phase 6]"""
    raise NotImplementedError("Phase 6")


@app.command()
def score(
    top: int = typer.Option(20, "--top"),
    sort: str = typer.Option("risk", "--sort"),
    filter_: str | None = typer.Option(None, "--filter"),
    explain: str | None = typer.Option(None, "--explain"),
) -> None:
    """Rank remediation actions. [Phase 6]"""
    raise NotImplementedError("Phase 6")


@app.command("demo-seed")
def demo_seed() -> None:
    """Run the full pipeline from committed fixtures, no credentials. [Phase 7]"""
    raise NotImplementedError("Phase 7")


@app.command()
def serve() -> None:
    """Start the API and UI. [Phase 7]"""
    raise NotImplementedError("Phase 7")


if __name__ == "__main__":
    app()
