# STATE

> Update at the end of every session (`/update-state` in Claude Code).
> This is the file every new session reads first. Its only value is being
> trustworthy — do not mark things done optimistically.

**Last updated:** 2026-08-10

## Completed

_(no phase fully complete yet)_

## Current numbers

| Metric | Value |
|---|---|
| Sources ingesting | 0 (connectors not built yet) |
| Raw findings | — |
| Issues | — |
| Remediation actions | — |
| Apparent assets → resolved | — |
| Dedup precision | — |
| Dedup recall | — |
| F1 | — |
| Review band % | — |
| Reduction ratio (findings→issues→actions) | — |
| Package-name agreement (manual baseline) | 166/166 1:1 groups, 100% (deb; from normalization-notes.md — code-measured version lands at ingest) |
| Tests | 34 passing; ruff + mypy(strict) clean |

## In progress

**Phase 0 — steps 1–5 of 8 done (schema + normalization layer), reviewed & approved.**

Done this session (plan-mode design approved first, per /phase-0):
- `src/fce/models/` — full §5 model set + Phase 0 additions (see decisions below).
  Enforced invariants with tests: idempotent `finding_id`, `raw` always retained,
  every finding carries ≥1 `IdentityClaim`, JSON round-trip lossless (Hypothesis).
- `src/fce/normalize/` — `packages.canonicalize_package` (measured: NO source
  aliasing, deb clean), `fingerprint.vuln_fingerprint`
  `(asset_id, cve_id, ecosystem, package_canonical)`, `severity.normalize_severity`
  (UNKNOWN→imputed 50, CVSS-first), `identifiers` (CVE/CWE/GHSA), `paths`.
- `config/package_aliases.yaml` emptied for deb **and** rpm (speculative seeds removed).
- Docs synced in the same change: MASTER-CONTEXT §5 and CLAUDE.md core-data-model.

Remaining for the Phase 0 gate (steps 6–8):
- `connectors/trivy.py` + `grype.py` (emit CONTAINER_IMAGE_DIGEST STRONG claim,
  BASE_IMAGE_DIGEST provenance, ecosystem, stable `source_native_id`, a
  `ScanOutcome` per scan capturing Trivy `Metadata.OS.EOSL`).
- `store/duckdb_store.py` (findings/assets/issues/…/`scan_outcomes`/`quarantine`;
  idempotent upsert on `finding_id`; pandera at the ingest boundary).
- `cli.py` `ingest` + `stats`; then run the code-measured ≥90% package-agreement
  check on real data (the acceptance gate).

## Open problems

- **Interpreter is Python 3.14.4, not the locked 3.12.** `requires-python=">=3.12"`
  permits it and mypy targets 3.12, but this deviates from the "Python 3.12" locked
  decision. Tests/lint pass on 3.14; decide whether to pin an explicit 3.12 venv
  before the interfaces harden. Low risk now, flagged so it isn't discovered later.
- **Canonicalization transforms for pypi/npm/maven/go are unmeasured** (Phase 0
  images are Debian-only). Covered by unit tests, not by real cross-tool data;
  re-measure in Phase 3 when those ecosystems appear. Marked `(unmeasured)` in code.
- `fixed_versions` / `fix_state` and per-scan `ScanOutcome` are modeled but only get
  populated once the connectors exist (step 6).

## Decisions differing from CLAUDE.md

- **2026-08-10 — Phase 0 schema additions over MASTER-CONTEXT §5** (approved in
  plan mode; docs updated in the same change). Driven by `docs/normalization-notes.md`:
  - `Finding.severity_method` (`cvss|native_map|imputed_default`) — severity kept
    per source; UNKNOWN is missing data → imputed neutral 50, never a low score, so
    a HIGH-in-Trivy/UNKNOWN-in-Grype finding is not silently understated.
  - `Finding.fixed_versions: list[str]` + `fix_state` replace scalar `fixed_version`
    (Trivy string vs Grype array; "no fix" ≠ "undetermined").
  - New `ScanOutcome` model + `ScanStatus` enum + `scan_outcomes` table. Absence of
    findings is not safety; gate "clean" on `coverage_trustworthy`.
  - `config/package_aliases.yaml` empty for deb **and** rpm — measured 0 aliases;
    sibling binaries are distinct packages, merging them is a false merge (P5).
    rpm not in the original directive but is the same pattern; removed as unmeasured.
  MASTER-CONTEXT §5 and CLAUDE.md already reflect all of the above.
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
