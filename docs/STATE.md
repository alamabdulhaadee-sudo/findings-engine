# STATE

> Update at the end of every session (`/update-state` in Claude Code).
> This is the file every new session reads first. Its only value is being
> trustworthy — do not mark things done optimistically.

**Last updated:** 2026-08-14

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

- **Phase 2 — Synthetic Data & Evaluation Harness. GATE PASSED (a real confusion
  matrix prints, reproducibly, from a seeded run).** Verified via the real CLI on
  the default `data/fce.duckdb` (5219 real findings used as templates AND kept in
  the corpus).
  - **Generator** (`src/fce/synth/generator.py`): seeded (`random.Random(seed)`,
    fixed base timestamp — no `datetime.now()`), emits a `GroundTruth`
    (duplicate/hard-negative/asset-truth/root-cause labels). `fce synth --assets
    500 --findings 20000 --seed 42` writes `data/synthetic/{findings,labels}.json`
    **byte-identically** across runs. Mutation list M1–M10 + hard-negative
    catalogue HN1–HN7 documented in `docs/plans/optimized-imagining-platypus.md`.
    The advisory-alias rate is an **input grounded in Phase-0 data** (`P_PYPI_ALIAS
    = 11/203 ≈ 0.054`), **not tuned** to a recall target.
  - **Harness/metrics/taxonomy** (`src/fce/evaluate/`): pairwise P/R/F1 per tier +
    overall (per-tier by re-running at `tiers={1}` vs `{1,2}`), B-cubed for issues
    and assets, asset false-merge/false-split, failure taxonomy with ≥3 concrete
    examples/category, `fce evaluate` writes `docs/METRICS.md`.
  - **Anti-circularity:** pairwise metrics are scored only over the labeled universe;
    real dupe-truth is never derived from the fingerprint key.
  - **Calibration artifact:** `tests/test_synth.py::test_synthetic_alias_mutations_are_no_easier_than_real_pairs`
    asserts synthetic advisory-alias dupes are missed at Tier 1+2 at least as often
    as the real 11 (both 0 recall) — the visible answer to "is the generator too
    easy?".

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
| **Dedup precision / recall / F1 (Tier 1+2)** | **precision 1.000 · recall 0.930 · F1 0.964** (Phase 2, labeled synthetic + 11 real) |
| Tests | **~108 passing + 11 xfailed** (adds `test_synth.py` + `test_evaluate.py`, incl. the named calibration test); ruff + ruff-format + mypy(strict) clean |
| Real-CLI verification | `fce resolve --report`, `fce dedupe --tier 1,2`, `fce dedupe --explain`, `fce synth`, `fce evaluate` all run clean against the **default `data/fce.duckdb`** |

### Phase 2 metrics (seeded, `--seed 42`; corpus = 5219 real + 20488 synthetic)

_Reproducible from `fce synth --assets 500 --findings 20000 --seed 42` →
`fce evaluate`; full report in `docs/METRICS.md`._

| Metric | Value |
|---|---|
| Pairwise dedup (Tier 1+2) | TP 3256 · FP **0** · FN 244 → **P 1.000 / R 0.930 / F1 0.964** |
| Recall decomposition | catchable dupes **1.000** (3256); advisory-alias/no-advisory **0.000** (244) — the deliberate Phase-4 gap |
| B-cubed issues | P 0.994 · R 0.988 · F1 0.991 |
| B-cubed assets | P 1.000 · R 1.000 · F1 1.000 |
| Asset resolution | apparent 1371 → resolved 704 (truth 704); **0** false-merge, **0** false-split clusters |
| Asset hard negatives (HN5 time-window, HN6 pollution) | **0/80** wrongly merged |
| Positive controls (HN7 corroborated weak merge) | **40/40** correctly merged |
| Failure taxonomy | advisory_scheme_divergence 171 · unfingerprintable 66 · cve_ghsa_alias 7 · **false merges 0** |
| Hard-negative share of labeled dedup pairs | **30%** (≥15% required) |
| Reproducibility | `synth` byte-identical across runs; `evaluate` metrics identical |

**Recall is 0.930, above the brief's 0.55–0.75 estimate — this is a reported
finding, not tuning.** The advisory-alias rate is grounded in Phase-0 data
(`P_PYPI_ALIAS = 11/203`); the real corpus is deb-heavy so most misses are
`CVE↔DLA/DSA` (M9) and vendor-native-only ids (M10), with `CVE↔GHSA` confined to
the small npm/pypi slice. If the corpus composition changes, recall moves — that
is the point. Precision is 1.000: deterministic Tier 2 produced **no** false merges
on 1500 dedup hard negatives (the brief's 0.97–0.99 assumes a few; ours had none).

**Note on the 1.45:1 aggregate:** it is below the ~1.8–2.2:1 headline, and that is
**data composition, not broken canonicalization** (package agreement is 226/226).
The per-image column proves it: the two fully-covered releases hit the band; the
aggregate is pulled down by debian 10.13's ~30% cross-source overlap and by
ubuntu:18.04 being Grype-only (Trivy returns 0 findings on that EOSL distro, so
nothing there can merge). Do **not** tune thresholds to chase the number.

## In progress

Nothing open. **Next: Phase 3 — Source Expansion** (`/phase-3`): Semgrep, Bandit,
tfsec, Trivy-IaC, Security Hub, Splunk, Sentinel + control-ID canonicalization. Two
things Phase 3 must carry from here: (1) add the SAST/misconfig store columns so
their dedup can be measured (Phase 2 metrics are **vuln-only by design**); (2) the
resolver's contradiction/weak/pollution paths are now exercised on *synthetic* host
findings through the harness, but still not on *real* data — Phase 3's host/IP
sources are the first real exercise.

## Open problems

- **Phase 2 eval runs the pipeline in-memory; scoped, and proven equivalent.** The
  harness calls `resolve_assets`/`run_dedup` on in-memory `Finding`s and never
  persists, so it **skips** three things `fce dedupe` on the real DB does: (a) the
  `upsert_findings` pandera boundary/quarantine check, (b) `read_findings` JSON→
  `Finding` rehydration, and (c) the `replace_resolution`/`replace_dedup`/
  `_insert_decisions` persistence path — the exact code (merge_decisions
  `ALTER ADD COLUMN` order) the Phase-1 incident hid in. **Can any reported metric
  differ? No.** Every field the Phase-2 metrics consume — the vuln fingerprint tuple
  `(asset_id, vuln_id, ecosystem, package_canonical)`, identity claims, `last_seen`,
  `source`, `finding_type` — is losslessly persisted and rehydrated; the only fields
  the store drops (`description`→`canonical_title`, and the SAST/secret columns) are
  **not inputs to any Phase-2 metric**. (`last_seen` loses tzinfo on round-trip but
  uniformly, so timedelta windowing is unchanged.) This is now enforced by
  `tests/test_evaluate.py::test_in_memory_eval_matches_full_duckdb_roundtrip`, which
  runs the corpus through the full store path and asserts **identical** issue
  membership and finding→asset map. The persistence path itself remains covered by
  `test_store.py` (incl. the column-order regression) and the real-DB
  `fce resolve`/`dedupe` run.
- **`P_DEB_ALIAS = 0.05` is an unmeasured estimate.** The pypi rate is grounded
  (11/203); the Debian DLA/DSA divergence rate is a placeholder flagged in
  `docs/METRICS.md` for Phase-3 re-validation against real deb/rpm scanner output.
- **Precision is exactly 1.000 on the synthetic hard negatives.** Honest for
  deterministic Tier 2 (each hard negative differs in one key field), but it means
  precision has no *real* stress until Tier 3 (Phase 4) introduces probabilistic
  merges; the false-merge taxonomy category is wired and currently empty.
- **Resolver not exercised on real data beyond STRONG–STRONG** (see caveat above).
  The first real test of contradiction/weak/pollution logic is Phase 3. (Phase 2
  now exercises those paths on *synthetic* host findings via HN5/HN6/HN7.)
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

- **2026-08-14 — Phase 2 metrics are vuln-only by design.** SAST/misconfig fields
  aren't rehydrated by the store until Phase 3, so measuring their dedup would score
  a schema gap, not dedup quality. The generator still emits identity-bearing
  DETECTION probes to exercise asset resolution, but pairwise dedup metrics cover
  vuln findings only. Not a tech-stack deviation; a scoping decision. No CLAUDE.md
  change needed.
- **2026-08-14 — Phase 2 sides with CLAUDE.md P5 over the phase brief on package
  aliases.** The brief listed `libssl1.1`/`openssl` as a duplicate mutation; that
  contradicts the Phase-0 0-alias measurement (sibling binaries are distinct).
  Case-folding (`Pillow`/`pillow`) is a duplicate (M6, caught); sibling binaries are
  a **hard negative** (HN2, refused). The stale example was corrected in
  `docs/plans/PHASE-2-synthetic-data-eval.md`.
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
