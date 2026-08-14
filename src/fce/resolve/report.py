"""Rendering for ``fce resolve`` / ``fce resolve --report``.

Prints the before -> after collapse and, with ``--report``, the contradiction
table (every refused merge, each explainable). It also contrasts the resolved
count against the *naive* connected-components count of the claim graph — the
baseline the gated resolver improves on. When they agree (as on real data today,
which carries only container-digest claims) there were no contradictions to
refuse; when the naive count is lower, connected components over-merged across a
polluted weak claim and the gating prevented a false merge.
"""

from __future__ import annotations

from collections import Counter

import networkx as nx
from rich.console import Console
from rich.table import Table

from fce.models import Finding
from fce.resolve.resolver import ResolutionResult


def naive_component_count(findings: list[Finding]) -> int:
    """Assets you'd get from plain connected components (no gating).

    Bipartite graph: finding nodes linked to their ``(kind, value)`` claim nodes;
    a connected component containing >=1 finding is one naive asset. This is what
    over-merges when a reused weak identifier bridges two hosts.
    """
    graph: nx.Graph = nx.Graph()
    finding_nodes: set[str] = set()
    for f in findings:
        fnode = f"f::{f.finding_id}"
        finding_nodes.add(fnode)
        graph.add_node(fnode)
        for c in f.identity_claims:
            cnode = f"c::{c.kind.value}::{c.value.strip().lower()}"
            graph.add_edge(fnode, cnode)
    return sum(1 for comp in nx.connected_components(graph) if comp & finding_nodes)


def render_resolution_report(
    result: ResolutionResult, findings: list[Finding], console: Console, *, full: bool
) -> None:
    naive = naive_component_count(findings)
    apparent = result.apparent_asset_count
    resolved = result.resolved_asset_count
    ratio = apparent / resolved if resolved else 0.0

    summary = Table(title="Asset resolution: before -> after")
    summary.add_column("metric")
    summary.add_column("value", justify="right")
    summary.add_row("findings", str(len(findings)))
    summary.add_row("apparent assets (per-source silos)", str(apparent))
    summary.add_row("naive claim-graph components", str(naive))
    summary.add_row("[bold]resolved assets[/bold]", f"[bold]{resolved}[/bold]")
    summary.add_row("reduction (apparent : resolved)", f"{ratio:.2f} : 1")
    console.print(summary)

    types = Counter(a.asset_type for a in result.assets)
    console.print("Asset types: " + "  ".join(f"{t}={n}" for t, n in sorted(types.items())))

    refusals = result.contradictions
    if naive == resolved and not refusals:
        console.print(
            "[dim]No contradictions refused — expected on data carrying only "
            "container-digest claims; weak-claim gating first bites in Phase 3.[/dim]"
        )

    if not full:
        console.print(
            f"[green]{len(result.assets)} assets resolved.[/green] "
            "Re-run with --report for the contradiction table."
        )
        return

    table = Table(title=f"Refused merges / contradictions ({len(refusals)})")
    for col in ("reason", "bridge", "detail", "left_finding", "right_finding"):
        table.add_column(col, overflow="fold")
    for d in refusals:
        ev = d.evidence
        bridge = ev.get("bridge", {})
        detail = {k: v for k, v in ev.items() if k not in {"reason", "bridge"}}
        table.add_row(
            str(ev.get("reason", "")),
            f"{bridge.get('kind', '')}={bridge.get('value', '')}",
            ", ".join(f"{k}={v}" for k, v in detail.items()),
            d.left_id[:20],
            d.right_id[:20],
        )
    if refusals:
        console.print(table)
    else:
        console.print("[dim]No refused merges to report.[/dim]")
