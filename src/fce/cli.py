"""Command-line interface. Subcommands are implemented phase by phase."""

from __future__ import annotations

import typer
from rich.console import Console

app = typer.Typer(
    name="fce",
    help="Multi-source security findings correlation and prioritization engine.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Show version."""
    console.print("fce 0.1.0")


@app.command()
def stats() -> None:
    """Summarize what's currently in the store. [Phase 0]"""
    raise NotImplementedError("Phase 0")


@app.command()
def ingest(
    source: str = typer.Option(..., "--source"), path: str = typer.Option(..., "--path")
) -> None:
    """Ingest scanner output into the store. [Phase 0]"""
    raise NotImplementedError("Phase 0")


@app.command()
def resolve(report: bool = typer.Option(False, "--report")) -> None:
    """Resolve findings to canonical assets. [Phase 1]"""
    raise NotImplementedError("Phase 1")


@app.command()
def dedupe(
    tier: str = typer.Option("all", "--tier"),
    explain: str | None = typer.Option(None, "--explain"),
) -> None:
    """Collapse findings into issues. [Phase 1, extended in Phase 4]"""
    raise NotImplementedError("Phase 1")


@app.command()
def synth(
    assets: int = typer.Option(500, "--assets"),
    findings: int = typer.Option(20000, "--findings"),
    seed: int = typer.Option(42, "--seed"),
) -> None:
    """Generate labeled synthetic findings. [Phase 2]"""
    raise NotImplementedError("Phase 2")


@app.command()
def evaluate(
    dataset: str = typer.Option("data/synthetic/", "--dataset"),
    report: str = typer.Option("docs/METRICS.md", "--report"),
) -> None:
    """Measure accuracy against labeled ground truth. [Phase 2]"""
    raise NotImplementedError("Phase 2")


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
