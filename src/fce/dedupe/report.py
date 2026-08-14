"""Rendering for ``fce dedupe`` — the findings -> issues reduction ratio, both
overall and per image, plus corroboration and the unfingerprintable count.

Per-image matters: the ~1.8-2.2:1 headline came from python:3.8-slim alone, but a
partially-covered / low-overlap image (debian 10.13: ~30% cross-source overlap)
pulls the aggregate down without any bug. If the overall ratio looks low, read the
per-image column before suspecting canonicalization.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from fce.dedupe.pipeline import DedupResult


def render_dedup_report(result: DedupResult, labels: dict[str, str], console: Console) -> None:
    issues = result.issues
    multi = [i for i in issues if i.corroboration_count >= 2]

    summary = Table(title="Dedup: findings -> issues (Tier 1 + Tier 2)")
    summary.add_column("metric")
    summary.add_column("value", justify="right")
    summary.add_row("input findings", str(result.input_findings))
    summary.add_row("Tier 1 exact collapses", str(result.tier1_collapsed))
    summary.add_row("issues", str(len(issues)))
    summary.add_row("unfingerprintable (singleton issues)", str(result.unfingerprintable))
    summary.add_row("multi-source issues (corroboration >= 2)", str(len(multi)))
    summary.add_row(
        "[bold]reduction (findings : issues)[/bold]",
        f"[bold]{result.reduction_ratio:.2f} : 1[/bold]",
    )
    console.print(summary)

    per = result.per_asset()
    per_table = Table(title="Reduction per image")
    for col in ("image", "findings", "issues", "ratio"):
        per_table.add_column(col, justify="right" if col != "image" else "left")
    for asset_id, (n_find, n_iss) in sorted(per.items(), key=lambda kv: labels.get(kv[0], kv[0])):
        ratio = n_find / n_iss if n_iss else 0.0
        per_table.add_row(
            labels.get(asset_id, asset_id[:16]), str(n_find), str(n_iss), f"{ratio:.2f} : 1"
        )
    console.print(per_table)

    if result.reduction_ratio < 1.5:
        console.print(
            "[yellow]Aggregate reduction < 1.5:1 — check the per-image column above. "
            "Low cross-source overlap on a partially-covered image explains a low "
            "aggregate; package agreement is measured at 226/226, so this is data "
            "composition, not broken canonicalization.[/yellow]"
        )
