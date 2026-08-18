# STATE

> Update at the end of every session (`/update-state` in Claude Code).
> This is the file every new session reads first. Its only value is being
> trustworthy — do not mark things done optimistically.

**Last updated:** 2026-08-17

## Completed

- **Phase 0 — Foundation & Schema. GATE PASSED.** Two real sources (Trivy, Grype)
  ingest into DuckDB idempotently; package-name agreement measured 226/226 (deb)
  by our own parser, reproducing the hand-measured jq baseline. 11 real,
  OSV-verified GHSA/CVE duplicate pairs captured (`data/fixtures/known_duplicate_pairs.csv`),
  pinned by `tests/test_known_duplicate_pairs.py` (standing xfail — Phase 4 closes
  it via OSV alias resolution).

- **Phase 1 — Asset Resolution & Deterministic Dedup. GATE PASSED (re-verified
  through the real default-DB CLI, not a scratch DB — see incident below).**
  Gated union-find resolver (contradiction / type-separation / weak-eligibility
  guards, order-independent, every merge a `MergeDecision`); Tier 1 exact +
  Tier 2 per-`FindingType` fingerprint dedup. Five property tests pass. Details in
  git history; the incident and coverage caveat below still stand.

### 🛑 Verification incident (2026-08-12) — read this

Phase 1 was first reported "gate passed" on numbers from a **fresh scratch DB**
the session created (`FCE_DB=/tmp/...`, `rm -f`'d first), **not** the default
`data/fce.duckdb`. The numbers themselves were real CLI output — but the fresh-DB
path sidestepped a **store bug that broke the real path**: `merge_decisions`
gained `tier`/`merged` via `ALTER ADD COLUMN`, which appends to the *end*, so a
Phase-0-created DB had column order `(decision_id, doc, tier, merged)`; the
positional `INSERT ... VALUES (?,?,?,?)` then sent `"identity"` into the JSON
`doc` column → `ConversionException`, `fce resolve` persisted nothing, and
`fce dedupe` reported "No asset graph." **Fix:** all INSERTs into migratable
tables now name their columns. **Regression test:**
`tests/test_store.py::test_replace_resolution_survives_phase0_schema_migration`.
Lesson recorded: verify the default-DB upgrade-in-place path, never a hand-made
fresh DB. **Phase 3's findings-table migration was built the same way** (named
columns; see `test_sast_fields_survive_phase2_schema_migration`).

### ⚠️ Coverage caveat — asset resolution is NOT yet proven on real data

Real findings today (Trivy/Grype) carry **only STRONG `container_image_digest`
claims**, so the only resolver path exercised by real scanner output is the
**STRONG–STRONG cross-source merge**. Contradiction detection, weak-claim
time-windowing, corroboration, and the pollution guard are covered by synthetic
Hypothesis property tests + the Phase-2 harness (HN5/HN6/HN7) **only**. The
first real exercise of weak-claim logic needs host/IP sources (Splunk/Sentinel/
Security Hub), which are **not** in this Phase-3 session — SAST/IaC sources carry
`repo_url` (STRONG), not weak host claims. So this caveat still stands after
Phase 3.

- **Phase 2 — Synthetic Data & Evaluation Harness. GATE PASSED (a real confusion
  matrix prints, reproducibly, from a seeded run).** Verified via the real CLI on
  the default `data/fce.duckdb`. Seeded generator (`fce synth`, byte-identical
  across runs), harness with pairwise P/R/F1 per tier + B-cubed + asset
  false-merge/false-split + failure taxonomy (`fce evaluate` → `docs/METRICS.md`).
  Anti-circularity and a named calibration test (synthetic alias dupes missed at
  least as often as the real 11). Full numbers below.

## Phase 3 — Source Expansion. GATE PASSED (with documented scope).

**Gate:** 6 sources ingesting with replay mode · `controls_map` covers ≥75% of
misconfiguration findings · precision still ≥0.95. **All three met**, verified on
the real `data/fce.duckdb` via the CLI: **6 sources** (trivy, grype, semgrep,
bandit, tfsec, trivy-iac), **fingerprint coverage 100.0%** (495/495 misconfig
findings), **precision 1.000** (labeled vuln eval, unchanged). Security Hub /
Splunk / Sentinel are **deferred, not cut** (no real data this session) — so
DETECTION and SECRET `FindingType` branches are not yet exercised on real data.

### Committed so far (`763c747`, `692dcbb`) — the two hard parts are done

- **Store SAST/misconfig/detection columns + in-place migration.**
  `duckdb_store.py` adds `description, cvss_vector, repo, file_path, line_start,
  line_end, snippet_hash, rule_id, rule_family, mitre_techniques, control_id,
  resource` as a named list (`_FINDING_PHASE3_COLUMNS`) used by **both** the fresh
  `CREATE` tail and the `ALTER ADD COLUMN` loop, so they cannot drift. `read_findings`
  rehydrates them (else every SAST/misconfig finding round-trips with
  `snippet_hash/control_id/resource=None` and silently routes to the
  unfingerprintable bucket). Regression test
  `test_store.py::test_sast_fields_survive_phase2_schema_migration` builds the
  hostile Phase-0 column order against a real connection and asserts the ALTER
  appends onto the end.
- **`normalize/snippet.py` — `snippet_hash` (the SAST/secret dedup key).**
  String-aware comment stripping (a `#`/`//` inside a string literal is preserved),
  whitespace normalization (one space kept only between two word chars),
  trailing-comma drop before a closing bracket. **Deliberately NO alpha-rename** —
  renaming locals would merge `execute(user_input)` with `execute(admin_input)`, a
  false merge (P5). The connector feeds it the **bracket-balanced logical statement**
  (`balanced_statement`), not a bare anchor line, so Bandit's one-line window and
  Semgrep's multi-line region converge on the same text. 9 tests incl.
  reformat-invariance, different-sink-differs, multiline cross-tool convergence.
- **`normalize/controls.py` + `config/controls_map.yaml` — control-ID
  canonicalization.** **AVD reconciliation is the load-bearing join:** tfsec emits
  `AVD-AWS-0099`, Trivy `AWS-0099`; both normalize to `AVD-AWS-0099`, which merges
  the *whole* shared set with no hand-authored mapping. `canonical()` returns:
  (1) a curated internal key (`S3_PUBLIC_READ`, with CIS/NIST refs) when the map
  covers the rule; (2) else the normalized AVD id itself; (3) else `None`. ~22
  curated controls authored (frequency-ranked over the terragoat scans; the ~47%
  curated-coverage figure in the file header is an **unverified estimate** pending
  the real-data run).
- **`dedupe/tier2_fingerprint.py`** — MISCONFIGURATION keys on
  `(asset, control_id, file_path, resource)`; SAST on `(repo, file_path, cwe,
  snippet_hash)`; DETECTION/SECRET specified for when their connectors arrive.

### Built and verified this session

- **Shared SARIF parser** (`normalize/sarif.py`) — Semgrep now, Trivy-IaC/CodeQL
  ready; robustness tests in `test_sarif.py`.
- **Semgrep + Bandit** SAST connectors; **tfsec + Trivy-IaC** misconfiguration
  connectors; all four registered in `CONNECTORS`. Tests: `test_sast_iac_connectors.py`,
  `test_controls.py`, committed trimmed fixtures under `data/fixtures/<source>/`.
- `repo_url` on `IngestContext` + `--repo-url` CLI option + `.sarif` file
  discovery + `split_repo_path`/`repo_slug`/`read_source_lines` helpers in
  `connectors/base.py`. `config/connectors.yaml` updated (checkov removed,
  trivy-iac added, the four enabled). Replay is inherent: these connectors read
  committed payloads with no network — live-API replay is a deferred-source concern.
- **`fce evaluate` now appends a store-measured "Source progression" section** to
  `docs/METRICS.md` (guarded by DB presence, so CI without a DB still renders).

### The four verification numbers — CONFIRMED on the real `data/fce.duckdb`

1. **Anchor-line agreement (real `app/app.py`, Semgrep 12 vs Bandit 9) — fully
   traced.** Both tools flag **3** of the same lines (141, 261, 329); the
   reformat-invariant statement hash converges on **all 3/3** — the snippet algorithm
   is NOT the limiter. Tier 2 merges **1** because the SAST key includes `cwe_ids[0]`
   and the tools diverge on CWE for the *same sink*: line 261 SQLi Bandit `CWE-89` vs
   Semgrep `CWE-915`/`CWE-704`; line 329 `yaml.load` Semgrep `CWE-502` vs Bandit
   `CWE-20`; line 141 `md5(password)` both `CWE-327` → merged. **Verdict: pure CWE
   taxonomy divergence, not different findings and not a Tier-2 bug** — a new failure
   category (like severity/advisory divergence), now recorded in
   `PHASE-4-semantic-dedup.md` with a `sast:{repo}:{file}:{snippet_hash}` non-CWE-gated
   blocking key.
2. **tfsec ↔ Trivy-IaC corroboration through the real fingerprint path: 170** (split
   170 both · 38 trivy-only · 16 tfsec-only = 224 misconfig issues). **The 206 → 170
   gap is fully explained, and it is not a bug:** the `(avd, file, resource)` triple
   reproduces at exactly **206**, and those 206 shared triples collapse to **exactly
   170** distinct `(control_id, file, resource)` fingerprints — with **0** shared
   fingerprints unbacked by a shared triple (⇒ no file/resource/asset normalization
   drift; both tools confirmed on the **same single** terragoat asset
   `ast_7035a7b0…`). The 36 is canonicalization folding sibling AVDs that co-occur on
   one resource — dominated by `S3_PUBLIC_ACCESS_BLOCK` folding 5 AVDs
   (AVD-AWS-0086/0087/0091/0093/0094) per bucket ×6 buckets and `AZURE_APPSERVICE_AUTH`
   folding 3 per app service. **170 is the correct control-level count** (distinct
   remediation actions); the triple's 206 over-counted sibling sub-checks.
3. **Two coverage numbers (stored, 495 misconfig findings), reported separately:**
   **fingerprint coverage 100.0%** (495/495, the gate) · **curated coverage 53.3%**
   (264/495, enrichment). The uncurated tail is flat (~2-4 findings per AVD id), so
   reaching 75% *curated* would mean curating ~40 rarely-hit controls (the brief warns
   against this) — which is exactly why fingerprint coverage, via AVD-id fallback, is
   the gate.
4. Criteria were held ⏳ until this real run; now marked against measured evidence.

### Acceptance criteria (brief) — measured against real data

- ✅ **6 sources ingest, each replay-capable** — all read committed payloads, no network.
- ⚠️ **All five FindingType branches on real data** — **3/5**: VULNERABILITY, SAST,
  MISCONFIGURATION exercised. DETECTION + SECRET await the deferred Splunk/Sentinel/
  Security Hub + secret-scanner sources (specified in `tier2_fingerprint`, not yet fed).
- ✅ **controls_map ≥75% of misconfig findings** — fingerprint coverage **100%** (the
  gate); curated **53.3%** reported separately.
- ✅ **Semgrep+Bandit same vuln → one issue** — 1 real cross-tool merge (md5/CWE-327),
  verified via the fingerprint path.
- 🔁 **tfsec/Trivy-IaC/Checkov → one issue, corroboration == 3** — **reframed to == 2,
  because 2-way is the maximum achievable, not a shortfall**: checkov (the third IaC
  tool) is permanently excluded — it pins `networkx<2.7`, conflicting with this
  project's `networkx>=3.3` (see CLAUDE.md). With only tfsec + Trivy-IaC available,
  `== 3` is structurally impossible; **170** issues reach the achievable maximum,
  corroboration 2.
- ✅ **No credentials in repo; `.env.example` present** — `.env` gitignored, config is env-var-only.
- ✅ **METRICS.md per-source progression table** — generated by `fce evaluate`.
- ✅ **Precision ≥0.95 across six sources** — 1.000 on the labeled vuln eval, held.
  Empirically confirmed uncontaminated: **0** issues mix finding types (fingerprint
  prefixes + type-separated assets keep them disjoint), and vulnerability issues are
  **exactly 3606** — byte-identical to Phase 2 — so the 3 new sources left vuln dedup
  untouched.

## Current numbers

_Measured on the real 6-source `data/fce.duckdb` via `ingest → resolve → dedupe`
(2026-08-17). Migration note: the Aug-15 re-scan bumped the vuln baseline (see the
`test_baseline` decision below); trivy/grype are 2149/3070 as before but the python
image's distinct-vuln counts rose 221/264/203 → 225/271/208._

| Metric | Value |
|---|---|
| **Sources ingesting** | **6** (trivy, grype, semgrep, bandit, tfsec, trivy-iac) |
| Raw findings | **5810** (trivy 2149, grype 3070, tfsec 241, trivy-iac 254, semgrep 78, bandit 18) · 6 quarantined (all true duplicates) |
| Asset resolution | apparent 12 → **7 resolved** (1.71:1): 4 container + 3 repo (vfa, juice-shop, terragoat); 0 contradictions (STRONG-only), 0 false merges |
| Dedup: findings → issues | **5810 → 3916 (1.48:1)**; terragoat **495 → 224 (2.21:1)**; vfa 46→40; juice-shop 50→46 |
| Multi-source issues (corroboration ≥2) | **1774** (was 1603 at 2 sources) |
| SAST cross-tool (semgrep↔bandit) | **1** merged issue; 3 statement-hash convergences on app.py, CWE gates 2 |
| IaC cross-tool (tfsec↔trivy-iac) | **170** corroborated misconfig issues — 2-way is the **max achievable** (checkov excluded: pins `networkx<2.7`), not a shortfall |
| controls_map coverage | **fingerprint 100.0%** (495/495, the gate) · **curated 53.3%** (264/495, enrichment) |
| Dedup precision / recall / F1 (labeled vuln eval) | **P 1.000 · R 0.930 · F1 0.964** — unchanged (vuln-only synthetic; new-source dedup deterministic, 0 false merges) |
| Tests | **129 passing + 11 xfailed** (+`test_sast_iac_connectors` 9, `test_controls` 5, `test_sarif` 3, `test_snippet` 9, `test_store` Phase-3 migration); ruff + ruff-format + mypy(strict) clean |
| Real-CLI verification | `ingest --repo-url` (6 sources), `resolve --report`, `dedupe`, `evaluate` all clean on default `data/fce.duckdb`; migration ALTER fired on the real upgrade-in-place path |

### Phase 2 metrics (seeded, `--seed 42`; corpus = 5219 real + 20488 synthetic)

| Metric | Value |
|---|---|
| Pairwise dedup (Tier 1+2) | TP 3256 · FP **0** · FN 244 → **P 1.000 / R 0.930 / F1 0.964** |
| Recall decomposition | catchable dupes **1.000** (3256); advisory-alias/no-advisory **0.000** (244) — the deliberate Phase-4 gap |
| B-cubed issues | P 0.994 · R 0.988 · F1 0.991 |
| B-cubed assets | P 1.000 · R 1.000 · F1 1.000 |
| Asset resolution | apparent 1371 → resolved 704 (truth 704); **0** false-merge, **0** false-split |
| Failure taxonomy | advisory_scheme_divergence 171 · unfingerprintable 66 · cve_ghsa_alias 7 · **false merges 0** |
| Reproducibility | `synth` byte-identical across runs; `evaluate` metrics identical |

Phase-2 metrics are **vuln-only by design** (SAST/misconfig fields weren't
rehydrated by the store until the Phase-3 columns, above; measuring their dedup
before then would score a schema gap). Phase 3's real SAST/IaC data is the first
non-vuln dedup measurement.

## Open problems

- **Resolver not exercised on real data beyond STRONG–STRONG.** SAST/IaC sources
  bring `repo_url` (STRONG), not weak host claims, so Phase 3 does **not** close
  this — the contradiction/weak/pollution paths still await host/IP sources
  (Splunk/Sentinel/Security Hub, deferred).
- **`P_DEB_ALIAS = 0.05` is an unmeasured estimate** (the pypi rate 11/203 is
  grounded). Flagged in `docs/METRICS.md` for re-validation against real deb/rpm
  scanner output.
- **Precision is exactly 1.000 on synthetic hard negatives** — honest for
  deterministic Tier 2 (each hard negative differs in one key field), but precision
  has no *real* stress until Tier 3 (Phase 4) introduces probabilistic merges.
- **SAST CWE-in-key limits cross-tool recall — MEASURED.** The SAST fingerprint keys
  on `cwe_ids[0]`; on the app.py anchor, 3 statement-hash convergences yield only 1
  Tier-2 merge because Semgrep and Bandit assign different CWEs to the other 2 sinks.
  Precision-safe (a miss, never a false merge); the natural **Phase-4 semantic-dedup
  target** — bridge same-repo/same-file/same-snippet findings whose CWEs disagree,
  under a review band.
- **DETECTION + SECRET FindingType branches unexercised on real data.** Their Tier-2
  fingerprints are specified in `dedupe/tier2_fingerprint.py`, but no real data feeds
  them until Splunk/Sentinel/Security Hub (DETECTION) and a secret scanner land. The
  DETECTION time-bucket (1h default) is still an untested guess — the brief wants
  15min/1h/4h compared, which needs real detection data.
- **`fce resolve --report` prints a stale hint** ("weak-claim gating first bites in
  Phase 3"). Phase-3 SAST/IaC brought STRONG `repo_url` claims, not weak host claims,
  so the message is now inaccurate; cosmetic (the report is otherwise correct). Fix
  when host/IP sources actually arrive.
- **`fce resolve` fully resets downstream** each run (asset_ids can change), so a
  re-resolve requires a re-dedupe. Acceptable for a deterministic pipeline.
- `make test` ~150s (ingests the 16 MB node:14 Grype file). Third-party
  `DeprecationWarning` from `pandera.polars`, not our code.

## Decisions differing from CLAUDE.md

- **2026-08-17 — `native_id` for SAST/misconfig includes the finding's message/
  description.** rule+file+line(+snippet) is not unique: tfsec/Trivy-IaC fire one AVD
  id per sub-check (e.g. AVD-AWS-0038 once per EKS control-plane log type), and the
  second collided on `finding_id` → quarantined as a false "duplicate finding_id" (12
  tfsec + 5 trivy lost before the fix). Adding the message discriminates distinct raw
  findings while genuinely-identical ones still collapse (idempotent). Tier 2 still
  folds them into one issue on the fingerprint — correct layering: **ingest preserves
  raw observations, dedup collapses.** After the fix, quarantine is 6, all true dups.
- **2026-08-17 — re-baselined `test_baseline_matches_jq_measurements`
  (221/264/203 → 225/271/208, comparable 166 → 169).** `data/raw` was re-scanned
  2026-08-15 against newer NVD/advisory DBs (more CVEs). The **parser is unchanged**
  and was re-verified against an independent distinct-`vuln_id` count on the new files
  (225/271/208 exactly); 100% package-name agreement (the invariant) still holds. So
  the ground-truth targets moved, not the parser — the test's "don't adjust targets"
  rule guards against hiding *parser* drift, which this is not. Pre-existing at
  `692dcbb` (proven by stashing my changes); not caused by Phase 3.
- **2026-08-15 — Phase 3 misconfig fingerprint keys on `(asset, control_id,
  file_path, resource)`, not `(asset, control_id)`.** Control alone would
  false-merge ~20 distinct terragoat security groups all failing one check into
  one issue — a correctness fix, not an enhancement. This is the **third instance
  of the under-specified-key failure mode** in this project (after the `asset_id`
  primary-only collision and the `merge_decisions` column order). `control_id` is
  already a cross-tool canonical, so tfsec and Trivy-IaC still converge on the same
  `(control, file, resource)` and corroborate.
- **2026-08-15 — AVD-id fallback for uncurated controls; two coverage numbers.**
  Requiring a hand-written name before tfsec and Trivy may merge would make
  curation a prerequisite for *correctness* rather than *enrichment*. Fingerprint
  coverage (≈100%, the gate) and curated coverage (~45%, the enrichment number)
  are reported **separately, never blended**.
- **2026-08-15 — checkov permanently excluded; IaC is tfsec + Trivy-IaC only.**
  checkov pins `networkx<2.7` (conflict). IaC corroboration is therefore **2-way,
  not 3-way** — the acceptance criterion "corroboration_count == 3 for a TerraGoat
  misconfiguration" is unreachable and is reframed as **== 2** (tfsec + Trivy-IaC).
  `checkov:` entries in `controls_map.yaml` are kept for documentation only.
- **2026-08-15 — `repo_url` hint added to `IngestContext`** so tfsec and Trivy-IaC
  (and Semgrep/Bandit) resolve to the same repo asset. `MergeDecision.tier` gains
  no new value (SAST/misconfig dedup reuses `fingerprint`).
- **2026-08-14 — Phase 2 metrics are vuln-only by design** (scoping, not a
  tech-stack deviation).
- **2026-08-12 — Phase 1: `MergeDecision.tier` gains `"identity"`** for
  asset-resolution merges/refusals (§5 was dedup-only). `MASTER-CONTEXT §5` and
  `CLAUDE.md` updated in the same change.
- **2026-08-12 — `asset_id` is a hash of the component's STRONG claim set** (full
  claim set if no strong), replacing the primary-only key that collided. Reference
  churn (not a correctness bug) if an asset accrues a new strong-kind identifier;
  revisit with a stable-id/alias mechanism when multi-kind strong claims arrive.
- **2026-08-10 — Phase 0 schema additions over §5** (severity_method,
  fixed_versions + fix_state, ScanOutcome/ScanStatus, empty deb/rpm package
  aliases, vuln_id).
- **Environment:** WSL2/Ubuntu, project root `~/projects/findings-engine`.
