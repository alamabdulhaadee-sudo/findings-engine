# STATE

> Update at the end of every session (`/update-state` in Claude Code).
> This is the file every new session reads first. Its only value is being
> trustworthy — do not mark things done optimistically.

**Last updated:** 2026-08-12

## Completed

- **Phase 0 — Foundation & Schema. GATE PASSED.** Two real sources (Trivy, Grype)
  ingest into DuckDB idempotently, and package-name agreement is measured at 100%
  (well above the ≥90% gate) by our own parser, reproducing the hand-measured jq
  baseline exactly.
- **11 real, OSV-verified GHSA/CVE duplicate pairs** captured from production PyPI
  scans (`data/fixtures/known_duplicate_pairs.csv`; pip/setuptools/wheel — Trivy
  reports the CVE, Grype the GHSA). All 11 GHSA IDs resolve through OSV to a CVE
  present in the Trivy set (11/11, non-positional). These are the project's first
  real *labeled* duplicate pairs. Documented in `docs/normalization-notes.md`;
  pinned by `tests/test_known_duplicate_pairs.py`.

## Current numbers

_Measured on the three baseline images (python:3.8-slim, node:14, ubuntu:18.04),
via `fce ingest` + `fce stats`._

| Metric | Value |
|---|---|
| Sources ingesting | 2 (trivy, grype) |
| Raw findings | 4568 (trivy 1838, grype 2730) |
| python:3.8-slim distinct vuln IDs | trivy 221 · grype 264 · **shared 203** (18 trivy-only, 61 grype-only) |
| Package-name agreement (1:1 groups) | **166/166 = 100%, 0 mismatches** (deb; python 120 + node 46) — code-measured |
| Idempotent re-ingest | ✅ 0 new rows on 2nd pass |
| EOSL coverage flag | ✅ ubuntu:18.04 + node:14 (debian 10) → eosl, coverage_trustworthy=False |
| Quarantined rows | 0 |
| Real labeled duplicate pairs (GHSA/CVE) | **11** (pypi; OSV-verified 11/11) — do NOT merge under Tier 2 today (by design; Phase 4 closes via OSV alias resolution) |
| Issues / Remediation actions | — (Phase 1 / Phase 5) |
| Dedup precision / recall / F1 | — (Phase 2 harness) |
| Reduction ratio (findings→issues→actions) | — (Phase 1+) |
| Tests | 58 passing + 11 xfailed (real-data baseline skips if data/raw absent); ruff + mypy(strict) clean |

## In progress

Nothing open. **Next: Phase 1 — asset resolution & deterministic dedup** (`/phase-1`),
to be started in a fresh session. The `CONTAINER_IMAGE_DIGEST` STRONG claims emitted
by both connectors, and the `vuln_fingerprint` key, are the inputs Phase 1's resolver
and Tier 1/2 dedup build on. The 11 real GHSA/CVE pairs are a standing xfail
(`tests/test_known_duplicate_pairs.py`) that Phase 4 (OSV alias resolution) must
close — remove the marker when it starts passing.

Phase 0 delivered (schema + normalization approved in plan mode first, then connectors):
- `src/fce/models/` — full §5 set + Phase 0 additions; invariants tested (idempotent
  `finding_id`, `raw` retained, ≥1 `IdentityClaim`, lossless JSON round-trip).
- `src/fce/normalize/` — `canonicalize_package` (NO source aliasing; deb measured
  clean), `vuln_fingerprint`, `normalize_severity` (UNKNOWN→imputed 50, CVSS-first),
  `identifiers`, `paths`.
- `src/fce/connectors/` — `base` (protocol + shared digest/PURL/timestamp helpers),
  `trivy`, `grype`. Both emit the STRONG image-digest claim; Grype adds
  BASE_IMAGE_DIGEST provenance; stable content-based `source_native_id`.
- `src/fce/store/duckdb_store.py` — idempotent upsert on `finding_id`, `scan_outcomes`
  (with `coverage_trustworthy`), pandera(.polars) boundary check → `quarantine`.
- `src/fce/stats.py` + `cli.py` `ingest`/`stats` — reproduce the jq baseline.
- `data/fixtures/{trivy,grype}/` — trimmed committed fixtures for connector tests.

## Open problems

- **Interpreter is Python 3.14.4, not the locked 3.12.** `requires-python=">=3.12"`
  permits it and mypy targets 3.12, but this deviates from the "Python 3.12" locked
  decision. Tests/lint pass on 3.14; decide whether to pin an explicit 3.12 venv
  before the interfaces harden. Low risk now, flagged so it isn't discovered later.
- **Canonicalization transforms for npm/maven/go are unmeasured** (Phase 0 images
  are Debian-only). Covered by unit tests, not by real cross-tool data; re-measure
  in Phase 3 when those ecosystems appear. Marked `(unmeasured)` in code. **PyPI is
  now partly measured:** the 11 real pip/setuptools/wheel pairs confirm
  `python-pkg`/`python` → `pypi` and 1:1 name agreement across tools; only the PEP
  503 separator transform (no separator-bearing names in this set) stays
  unit-tested-only. See `docs/normalization-notes.md`.
- **EOSL semantics are broader than "zero findings."** Trivy flags node:14
  (Debian 10, EOL 2026) as EOSL yet still returns 1450 findings; we mark it
  PARTIAL / `coverage_trustworthy=False`. That is defensible (frozen vuln DB =
  degraded coverage) but means "partial" ≠ "empty". Revisit if Phase 6 scoring
  wants to distinguish "EOSL with findings" from "EOSL, silent".
- **`fce ingest --path <dir>` ingests the whole directory**, incl. python:3.9 which
  is not part of the documented baseline. The 221/264/203/166 reproduction ingests
  the three baseline images specifically (see `tests/test_baseline.py`).
- The real-data baseline test ingests the full (16 MB) node:14 Grype file, so
  `make test` takes ~100 s locally; it is skipped where `data/raw` is absent.
- Third-party `DeprecationWarning` from `pandera.polars` (`pl.concat how=`), not
  our code.
- **Python 3.14.4 venv** (above) still stands.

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
  - `Finding.vuln_id` (added during connectors) — the scanner's primary advisory id
    (CVE, but also GHSA/DLA/TEMP). Needed to count "distinct vulnerabilities"
    faithfully: CVE-pattern-only undercounts (python:3.8-slim trivy 221→216,
    grype 264→253). It is also the value the Tier 2 fingerprint keys on.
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
