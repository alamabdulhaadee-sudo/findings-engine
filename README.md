# Findings Correlation Engine

> **Rename this project before publishing.** Pick something neutral —
> Confluence, Coalesce, Braid, Weft, Sift, Converge. Check PyPI and GitHub for
> collisions first.

A multi-source security findings correlation and prioritization engine. Ingests
findings from container scanners, SAST, IaC scanners, cloud posture tools and
SIEMs; resolves them to a unified asset graph; deduplicates across tools; groups
them by root cause; and produces an explainable, risk-ranked remediation queue.

**Status:** in development. See `docs/STATE.md`.

---

## Quickstart

```bash
bash scripts/bootstrap.sh      # env + directories
source .venv/bin/activate
bash scripts/fetch_targets.sh  # clone vulnerable apps
bash scripts/run_scans.sh      # generate real findings
claude                         # start Claude Code → /phase-0
```

## The idea

Two collapses, not one:

1. **Findings → Issues** — deduplication: the same problem reported multiple
   times by different tools.
2. **Issues → Remediation Actions** — root-cause correlation: *different*
   problems that share one fix.

The load-bearing insight is that deduplication is downstream of **asset entity
resolution**. You cannot know two findings are duplicates until you know
`i-0abc123`, `WIN-SRV-04` and `10.0.4.12` are the same machine.

## Documentation

| File | Contents |
|---|---|
| `CLAUDE.md` | Project memory — auto-loaded by Claude Code |
| `docs/STATE.md` | Current progress and measured numbers |
| `docs/plans/` | Phase-by-phase build specs |
| `docs/DESIGN.md` | Technical writeup |
| `docs/METRICS.md` | Auto-generated accuracy results |

## Disclaimer

An independent implementation of a well-documented security-industry concept.
Not affiliated with, derived from, or containing code or assets from any
vendor's product.

## License

MIT
