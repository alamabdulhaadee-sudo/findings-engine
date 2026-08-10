# STATE

> Update at the end of every session (`/update-state` in Claude Code).
> This is the file every new session reads first. Its only value is being
> trustworthy — do not mark things done optimistically.

**Last updated:** not yet started

## Completed

_(none)_

## Current numbers

| Metric | Value |
|---|---|
| Sources ingesting | 0 |
| Raw findings | — |
| Issues | — |
| Remediation actions | — |
| Apparent assets → resolved | — |
| Dedup precision | — |
| Dedup recall | — |
| F1 | — |
| Review band % | — |
| Reduction ratio (findings→issues→actions) | — |

## In progress

Phase 0 — not started. First task: run `bash scripts/bootstrap.sh`, then
`scripts/run_scans.sh`, then do the manual Trivy/Grype diff exercise before
writing any code.

## Open problems

_(none yet)_

## Decisions differing from CLAUDE.md

- **2026-08-10 — checkov/networkx conflict, resolved during initial setup.**
  During environment setup, adding `checkov>=3.2` (which pins `networkx<2.7`)
  conflicted with this project's original `networkx>=3.3` requirement. Two
  changes were made together to resolve it: checkov was removed from the
  `connectors` optional dependencies in `pyproject.toml`, and — undocumented
  at the time — the base `networkx` constraint was quietly relaxed from
  `>=3.3` to `>=2.7` as part of the same fix. Only the checkov removal was
  recorded here originally; the `networkx` relaxation was found later as a
  latent risk (a future `uv sync` could legitimately resolve to a 2.x
  `networkx`, and graph code would behave differently with no error).
  **`networkx` has since been reverted to `>=3.3`** in `pyproject.toml`
  since checkov is gone and nothing else forces the loose pin. Installed
  version is `networkx==3.6.1`, so no downgrade occurred — `uv sync` was
  re-run to confirm the lockfile resolves cleanly at the tighter constraint.
  Phase 3 IaC coverage still comes from **tfsec** and **Trivy-IaC** instead
  of checkov. `CLAUDE.md` Locked technical decisions and Repository layout
  sections already reflect the checkov removal.
- **Environment:** development happens under WSL2/Ubuntu, project root at
  `~/projects/findings-engine`.
