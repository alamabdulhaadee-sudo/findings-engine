# STATE

> Update at the end of every session (`/update-state` in Claude Code).
> This is the file every new session reads first. Its only value is being
> trustworthy — do not mark things done optimistically.

**Last updated:** 2026-08-12

## Completed

- **Phase 0 — Foundation & Schema. GATE PASSED.** Two real sources (Trivy, Grype)
  ingest into DuckDB idempotently; package-name agreement measured 226/226 (deb)
  by our own parser, reproducing the hand-measured jq baseline. 11 real,
  OSV-verified GHSA/CVE duplicate pairs captured (`data/fixtures/known_duplicate_pairs.csv`),
  pinned by `tests/test_known_duplicate_pairs.py` (standing xfail — Phase 4 closes
  it via OSV alias resolution).

- **Phase 1 — Asset Resolution & Deterministic Dedup. GATE PASSED (re-verified
  through the real default-DB CLI, not a scratch DB — see incident below).**
  - **Resolver** (`src/fce/resolve/`): identity-claim graph → **gated union-find**
    (networkx `UnionFind`) with contradiction detection. Not plain connected
    components, because components cannot *refuse* an edge. Three guards run before
    every union — (1) type separation, (2) strong contradiction (no component holds
    two values of one STRONG kind), (3) weak eligibility (corroboration ≥2 sources +
    time window + pollution guard). Candidate bridges are a canonically-ordered
    function of the finding *set*, so resolution is order-independent. Every
    merge/refusal is a `MergeDecision`. `fce resolve [--report]` wired; assets +
    `finding_assets` map + decisions persisted.
  - **Dedup** (`src/fce/dedupe/`): Tier 1 exact `(source, source_native_id)`; Tier 2
    per-`FindingType` fingerprint (vuln reuses `normalize.vuln_fingerprint`, version
    excluded). Grouping keys on the fingerprint alone, so vuln issues are per-asset
    and SAST issues are repo-scoped (may span assets — the documented exception).
    Unfingerprintable findings become counted singleton issues, never dropped.
    `Issue.corroboration_count` = distinct sources. `fce dedupe --tier 1,2
    [--explain <issue_id>]` wired; issues persisted; reduction reported overall +
    per image.
  - All **five property tests pass** (idempotence, commutativity, conservation,
    no-cross-asset + SAST exception, strong-claim safety). No false merges on strong
    claims.

### 🛑 Verification incident (2026-08-12) — read this

Phase 1 was first reported "gate passed" on numbers from a **fresh scratch DB**
the session created (`FCE_DB=/tmp/...`, `rm -f`'d first), **not** the default
`data/fce.duckdb`. The numbers themselves were real CLI output — but the fresh-DB
path sidestepped a **store bug that broke the real path**: `merge_decisions`
gained `tier`/`merged` via `ALTER ADD COLUMN`, which appends to the *end*, so a
Phase-0-created DB has column order `(decision_id, doc, tier, merged)`; the
positional `INSERT ... VALUES (?,?,?,?)` then sent `"identity"` into the JSON
`doc` column → `ConversionException`, and `fce resolve` persisted nothing, so
`fce dedupe` reported "No asset graph." A fresh DB has the correct order and never
hit it. **Fix:** all INSERTs into migratable tables now name their columns.
**Regression test:** `tests/test_store.py::test_replace_resolution_survives_phase0_schema_migration`
reproduces the hostile column order against a real connection (verified failing
before the fix, passing after). **Re-verified:** `resolve`/`dedupe`/`--explain`
all now run clean against the real `data/fce.duckdb`. Lesson recorded: verify the
default-DB upgrade-in-place path, never a hand-made fresh DB.

### ⚠️ Coverage caveat — read before trusting "Phase 1 complete"

**Asset resolution is NOT yet proven on real data.** Real findings today carry
**only STRONG `container_image_digest` claims**, so the only resolver path
exercised by real scanner output is the **STRONG–STRONG cross-source merge**
(unify Trivy's and Grype's view of one image). **Contradiction detection,
weak-claim time-windowing, corroboration, and the pollution guard are covered by
synthetic Hypothesis property tests ONLY** — there are no hostnames/IPs/ARNs in
the data until **Phase 3** (Splunk/Sentinel) brings them. Consequently the
`fce resolve --report` contradiction table is **empty on real data by design**
(there is nothing to contradict); its mechanism is demonstrated non-empty in
`tests/test_resolve.py`. Every such code path is marked `synthetic-only until
Phase 3`.

## Current numbers

_Measured on 4 baseline images (python:3.8-slim + node:14 (debian 10.13) +
debian 12.7/13.1 + ubuntu:18.04), via `fce ingest` → `resolve` → `dedupe`._

| Metric | Value |
|---|---|
| Sources ingesting | 2 (trivy, grype) |
| Raw findings | 5219 (trivy 2149, grype 3070) |
| **Asset resolution** | apparent per-source silos **7 → 4 resolved assets** (1.75:1); naive claim-graph components 4 = resolved 4 |
| Contradictions refused (real data) | **0** (expected — digest-only; mechanism tested synthetically) |
| False merges on strong claims | **0** (property-5 guard) |
| **Dedup: findings → issues** | **5219 → 3606 (1.45:1 overall)**; Tier 1 collapses 0; unfingerprintable 0 |
| Reduction per image | debian 12.7 **1.82:1**, debian 13.1 **1.84:1** (both in the expected 1.8–2.2 band); debian 10.13 1.37:1 (low cross-source overlap); ubuntu 18.04 1.00:1 (Grype-only/EOSL — one source can't corroborate) |
| Multi-source issues (corroboration ≥2) | **1603** |
| Same-CVE/same-image/two-scanner → one issue, corroboration==2 | ✅ verified via `fce dedupe --explain` |
| Idempotent re-ingest / re-resolve | ✅ |
| Real labeled GHSA/CVE pairs | 11 (still xfail; Phase 4 closes) |
| Remediation actions / scoring | — (Phase 5 / Phase 6) |
| Dedup precision / recall / F1 | — (Phase 2 harness) |
| Tests | **79 passing + 11 xfailed** (incl. 3 store tests on a real DuckDB connection, one a regression for the column-order bug); ruff + ruff-format + mypy(strict) clean |
| Real-CLI verification | `fce resolve --report`, `fce dedupe --tier 1,2`, `fce dedupe --explain` all run clean against the **default `data/fce.duckdb`** (the migrated Phase-0 schema) |

**Note on the 1.45:1 aggregate:** it is below the ~1.8–2.2:1 headline, and that is
**data composition, not broken canonicalization** (package agreement is 226/226).
The per-image column proves it: the two fully-covered releases hit the band; the
aggregate is pulled down by debian 10.13's ~30% cross-source overlap and by
ubuntu:18.04 being Grype-only (Trivy returns 0 findings on that EOSL distro, so
nothing there can merge). Do **not** tune thresholds to chase the number.

## In progress

Nothing open. **Next: Phase 2 — Synthetic Data & Eval Harness** (`/phase-2`), the
**credibility gate** (confusion matrix must print). Phase 2 is also what finally
puts *labeled* numbers on the dedup precision/recall that Phase 1 can only assert
structurally.

## Open problems

- **Resolver not exercised on real data beyond STRONG–STRONG** (see caveat above).
  The first real test of contradiction/weak/pollution logic is Phase 3.
- **`read_findings()` rehydrates only persisted columns.** SAST/secret-specific
  fields (`repo`, `file_path`, `snippet_hash`, `control_id`, `description`, etc.)
  are not stored as columns, so a store-loaded Finding has them as `None`. This is
  fine for Phase 1 (vuln-only real data; the vuln fingerprint fields are all
  persisted), but **Phase 3 must add those columns** alongside the connectors that
  emit them, or SAST/misconfig dedup will silently route everything to the
  unfingerprintable bucket. `canonical_title` also degrades to longest-title
  (descriptions aren't persisted) for store-loaded findings.
- **`fce resolve` fully resets downstream** (issues + all merge_decisions) on each
  run, since asset_ids can change. Re-running resolve therefore requires re-running
  dedupe. Acceptable for a deterministic pipeline; revisit if it becomes a UX wart.
- Interpreter still 3.14-capable locally though pinned target is 3.12 (Phase 0
  note); ran this session on 3.12.13. Low risk.
- EOSL semantics (node:14 PARTIAL with findings; ubuntu:18.04 SCANNED-but-empty for
  Trivy) still stand from Phase 0. `make test` ~100s (ingests the 16 MB node:14
  Grype file); skipped where `data/raw` absent.
- Third-party `DeprecationWarning` from `pandera.polars`, not our code.

## Decisions differing from CLAUDE.md

- **2026-08-12 — Phase 1: `MergeDecision.tier` gains `"identity"`.** The resolver
  emits the same audit record for asset merges/refusals as dedup does for issues,
  but §5's Literal was dedup-only (`exact|fingerprint|semantic|manual`). Added
  `"identity"`. `MASTER-CONTEXT §5` and `CLAUDE.md` core-data-model updated in the
  same change. The `merge_decisions` table lifts `tier`/`merged` into columns so a
  re-resolve can wipe only its own decisions.
- **2026-08-12 — `asset_id` is a hash of the component's STRONG claim set** (full
  claim set if no strong), replacing the initial `sha256(asset_type:primary_kind:
  primary_value)`. **Why the change:** the primary-only key **collided** — two
  distinct resolved components whose only identity was the same reused weak claim
  (e.g. `private_ip=10.0.4.12`, kept apart by the corroboration rule) hashed to the
  same id, so `finding_to_asset` mapped two components to one asset_id. Tests
  `test_weak_bridge_needs_two_distinct_sources` / `test_..._outside_time_window`
  caught it. Keying on the whole strong set is collision-free (two components can't
  share a strong value without having merged) and never weakens property 5.
  Paired with folding components that share an id (identical identity ⇒ one asset).
  **Stability caveat (answer to "is asset_id stable when a finding adds a claim?"):**
  stable when a new finding carries the *same* strong claim (the only real case
  today — one strong kind, the digest) or adds a *weak* claim to a strong-keyed
  asset; it **changes** if the asset accrues a *new strong identifier of a different
  kind* (the strong set grows) or if a no-strong asset gains any claim. That is
  reference churn, not a correctness bug — `fce resolve` fully recomputes and resets
  downstream each run, so it stays internally consistent; but `asset_id` is not yet
  a durable external handle across data changes. Revisit with an alias/stable-id
  mechanism in Phase 3 when multi-kind strong claims first appear.
- **2026-08-10 — Phase 0 schema additions over §5** (severity_method, fixed_versions
  + fix_state, ScanOutcome/ScanStatus, empty deb/rpm package aliases, vuln_id). See
  git history; unchanged this session.
- **2026-08-10 — checkov/networkx conflict.** checkov dropped; `networkx>=3.3`
  restored (installed 3.6.1). Phase 3 IaC comes from tfsec + Trivy-IaC.
- **Environment:** WSL2/Ubuntu, project root `~/projects/findings-engine`.
