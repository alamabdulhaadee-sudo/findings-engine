# CLAUDE.md — Findings Correlation Engine

> Claude Code loads this file automatically at the start of every session.
> It replaces pasting the master context by hand. Keep it current.

---

## What this project is

A **multi-source security findings correlation and prioritization engine**.

Given N findings from M heterogeneous security tools, produce a deduplicated,
root-cause-grouped, risk-ranked list of **distinct remediation actions**, where
the collapse from findings to actions is defensible and the ranking is explainable.

This is a **portfolio project** targeting SOC analyst / detection engineering
roles. It is not a commercial product and is not affiliated with any vendor.
No proprietary code, assets, or branding from any company is reproduced.

### The two-stage collapse (the whole thesis)

1. **Findings → Issues** — deduplication: the same problem reported multiple
   times by different tools or across scans.
2. **Issues → Remediation Actions** — root-cause correlation: *different*
   problems that share one fix (same base image, same IaC module, same lockfile).

Stage 2 is the differentiator. Most projects in this space stop after stage 1.

### The load-bearing insight

**Deduplication is downstream of asset entity resolution.** You cannot know two
findings are duplicates until you know `i-0abc123`, `WIN-SRV-04`, `10.0.4.12`,
and `arn:aws:ec2:...` are the same machine. Asset resolution is built first;
everything depends on it.

---

## Non-negotiable principles

Apply these in every session. **If I ask for something that violates one, push
back and say so** rather than silently complying.

| # | Principle |
|---|---|
| P1 | **Depth over breadth.** A narrow slice that genuinely dedupes beats a broad recreation that is mostly mocked. |
| P2 | **Measured, not asserted.** Every accuracy claim is backed by the eval harness against labeled ground truth. |
| P3 | **Explainable by construction.** Every merge writes a `MergeDecision` with evidence. Every score emits per-factor contributions. |
| P4 | **Deterministic before probabilistic.** Exhaust exact and fingerprint matching before reaching for embeddings. |
| P5 | **Never auto-merge in the uncertain band.** Route to review. A false merge *hides a real vulnerability* — precision beats recall. |
| P6 | **Real data first.** Synthetic data amplifies and labels; it never replaces real scanner output. |
| P7 | **Scope discipline is a feature.** The out-of-scope list goes in the README. |

---

## Locked technical decisions

**Do not relitigate these.** If a change seems necessary, say why, and if I
agree, update this file in the same commit.

| Layer | Choice |
|---|---|
| Language | Python 3.12 |
| Env / packaging | `uv` |
| Schema | Pydantic v2, OCSF-aligned (Finding classes 2002 / 2003 / 2004) |
| Storage | DuckDB + Parquet (embedded, no server) |
| Dataframes | Polars |
| Graph | NetworkX |
| Fuzzy string | rapidfuzz |
| Embeddings | sentence-transformers `all-MiniLM-L6-v2` (CPU) |
| Blocking / ANN | sklearn `NearestNeighbors` (FAISS only above ~100k findings) |
| Classifier | sklearn `LogisticRegression` first — interpretable coefficients |
| CLI | Typer + Rich |
| API / UI | FastAPI + Streamlit |
| Testing | pytest + Hypothesis |
| Data contracts | pandera |
| Lint / types | ruff + mypy (strict) |

**Deviations from this table:**

- **checkov is not used.** `checkov>=3.2` pins `networkx<2.7`, which conflicts
  with this project's `networkx` requirement. Phase 3 IaC coverage comes from
  **tfsec** and **Trivy-IaC** instead. See `docs/STATE.md` for the dated
  decision record.

**Explicitly rejected** — do not introduce without written justification in
`docs/DESIGN.md`: Kafka, Elasticsearch, Neo4j, Airflow, Prefect, Kubernetes,
Postgres, Spark, React, **any LLM API call at runtime**.

The no-LLM-at-runtime rule matters: this pipeline must be deterministic,
reproducible, and explainable. That is a design position I need to defend in
interviews, so don't quietly add an API call to solve a hard matching problem.

---

## Pipeline and CLI surface

```
ingest → normalize → resolve → dedupe → correlate → score → serve
```

```bash
fce ingest    --source trivy --path data/raw/trivy/
fce resolve   [--report]
fce dedupe    --tier all  [--explain <issue_id>]
fce correlate [--top N]
fce enrich    --intel epss,kev
fce score     [--top N] [--sort efficiency] [--filter kev] [--explain <action_id>]
fce evaluate  --dataset data/synthetic/ --report docs/METRICS.md
fce synth     --assets 500 --findings 20000 --seed 42
fce demo-seed
fce serve
```

---

## Repository layout

```
src/fce/
  models/       Finding, Asset, Issue, RemediationAction, claims, MergeDecision
  connectors/   trivy grype semgrep bandit tfsec trivy_iac splunk sentinel
                securityhub  (checkov dropped — see Locked technical decisions)
  normalize/    OCSF mapping, packages, severity, paths, identifiers, snippet,
                sarif, controls
  resolve/      claim_graph, resolver, report
  dedupe/       tier1_exact, tier2_fingerprint, blocking, features,
                tier3_semantic, cohesion, issue_builder
  correlate/    provenance_graph, rules/, validator, blast_radius
  score/        model, explain, sensitivity, intel/
  evaluate/     metrics, harness, taxonomy
  synth/        generator
  store/        duckdb_store
  api/ ui/      FastAPI + Streamlit (Phase 7 only)
config/         scoring.yaml controls_map.yaml package_aliases.yaml
                resolution.yaml thresholds.yaml connectors.yaml
docs/plans/     phase briefs — the authoritative spec for each phase
docs/STATE.md   current progress and numbers — READ THIS FIRST
```

---

## Core data model

Defined in `src/fce/models/`. Full spec in `docs/plans/00-MASTER-CONTEXT.md` §5.

Key types: `IdentityClaim` (kind, value, **strength: STRONG|WEAK**, observed_at,
source) · `ProvenanceClaim` (ami_id, base_image_digest, iac_module,
package_manifest, ...) · `Finding` · `Asset` · `Issue` · `RemediationAction` ·
`MergeDecision`.

**Phase 0 additions to §5** (empirical justification in
`docs/normalization-notes.md`, decision record in `docs/STATE.md`):

- `Finding.severity_method: SeverityMethod` (`cvss` | `native_map` |
  `imputed_default`). Severity is kept **per source** and never collapsed here;
  `UNKNOWN` is missing data → imputed neutral **50** (never a low score), flagged
  so issue-level aggregation prefers a source that actually measured severity.
- `Finding.fixed_versions: list[str]` + `fix_state: FixState` replace §5's scalar
  `fixed_version` (Trivy string vs Grype array; "no fix" ≠ "undetermined").
- New `ScanOutcome` model + `ScanStatus` enum. **Absence of findings is not
  evidence of safety** — any "clean" inference must gate on
  `ScanOutcome.coverage_trustworthy` (Trivy silently returns 0 findings on EOSL
  distros). Persisted in a `scan_outcomes` table.
- `config/package_aliases.yaml` starts **empty for deb and rpm**: measured 0
  aliases across 166 1:1 groups; sibling binaries (`openssl`/`libssl3`) are
  distinct packages and merging them is a false merge (P5). The Tier 2 vuln
  fingerprint keys on `(asset_id, cve_id, ecosystem, package_canonical)`.
- `Finding.vuln_id` holds the scanner's primary advisory id (CVE, but also
  GHSA/DLA/TEMP). It is what the fingerprint keys on and what "distinct
  vulnerabilities" counts — counting CVE-pattern only undercounts (Trivy
  221 → 216, Grype 264 → 253 on python:3.8-slim).

**Phase 1 addition to §5** (decision record in `docs/STATE.md`): `MergeDecision.tier`
gains **`"identity"`** for asset-resolution merges/refusals (§5 was dedup-only:
`exact|fingerprint|semantic|manual`). The resolver emits the same audit record for
asset merges as dedup does for issues. `MASTER-CONTEXT §5` reflects this.

**Phase 3 additions to §5** (decision records in `docs/STATE.md`): SAST/IaC connectors
emit a STRONG `repo_url` `IdentityClaim` (via the `IngestContext.repo_url` hint) so a
repo's findings resolve to one asset; `Finding.control_id` is a **canonical**
misconfiguration key (`normalize.controls`: curated internal key, else the reconciled
AVD id, else `None`). Misconfiguration dedup keys on `(asset, control_id, file_path,
resource)` and SAST on `(repo, file_path, cwe, snippet_hash)` — both reuse the
existing `fingerprint` tier (no new `MergeDecision.tier` value). **checkov is
permanently excluded** (networkx conflict), so IaC corroboration is **2-way** (tfsec +
Trivy-IaC); the brief's `corroboration_count == 3` acceptance criterion is reframed to
`== 2`.

Invariants that must hold and should be covered by tests:

- `finding_id = uuid5(NAMESPACE_URL, f"{source}:{source_native_id}")` — ingestion
  is idempotent
- `Finding.raw` is **always** retained
- Every finding carries ≥1 `IdentityClaim`
- Every finding ends in exactly one `Issue`
- Every issue belongs to exactly one `RemediationAction`
- `factor_contributions` sums to `score`
- Assets of different `asset_type` never merge
- Two findings with contradicting STRONG claims of the same kind never share an
  `asset_id`

---

## Working agreements for Claude Code

**Read `docs/STATE.md` first** in every session. It has current progress,
numbers, and open problems.

**Work one phase at a time.** The phase briefs in `docs/plans/` are the
authoritative spec. Invoke `/phase-0` … `/phase-8` to load one.

**Use plan mode for anything algorithmic.** Asset resolution, fingerprints,
blocking, cohesion checking, scoring — propose the approach and let me review it
before writing code. Plumbing (parsers, CLI wiring, store methods) you can just
write.

**Write the test with the code**, not after. Property tests via Hypothesis for
anything in `resolve/`, `dedupe/`, or `correlate/`.

**After any change to correlation or scoring logic, re-run `fce evaluate`** and
report the metric delta. If precision drops below 0.93, stop and tell me — do not
compensate by raising thresholds.

**Verify acceptance criteria against the real `data/fce.duckdb` via the actual
CLI — never a scratch or in-memory DB.** Scratch/`:memory:` DBs are for tests
only. A fresh DB is built by `CREATE TABLE` with clean column order, so it cannot
exercise the `ALTER ADD COLUMN` upgrade-in-place path a real user takes — that is
exactly where a Phase-1 store bug hid (see `docs/DESIGN.md` running notes). Run the
default-DB path end to end, and always state which DB a reported number came from.

**Update `docs/STATE.md` at the end of every session** with new numbers,
completed work, and open problems.

**Never commit credentials.** Config references env vars only; `.env` is
gitignored. This is a security project — hardcoded secrets in the repo would be a
fatal impression on a reviewer.

**Don't tune to the eval set.** If a fix makes metrics better by special-casing
the synthetic generator's mutations, that's measuring nothing. Say so.

**Environment:** WSL2/Ubuntu, project lives at `~/projects/findings-engine`.

### Commands

```bash
make demo        # full pipeline from fixtures, no credentials needed
make test        # pytest
make lint        # ruff + mypy
make eval        # fce evaluate → docs/METRICS.md
```

---

## Current phase

See `docs/STATE.md`. Phase briefs live in `docs/plans/`.

| Phase | Title | Gate |
|---|---|---|
| 0 | Foundation & Schema | 2 sources ingest into DuckDB |
| 1 | Asset Resolution & Deterministic Dedup | reduction ratio reported |
| 2 | Synthetic Data & Eval Harness | **confusion matrix prints** ← credibility gate |
| 3 | Source Expansion | 6 sources, metrics hold |
| 4 | Semantic Dedup (Tier 3) | F1 improves, review band works |
| 5 | Root-Cause Correlation | issues → actions collapse |
| 6 | Prioritization & Scoring | explainable ranked queue |
| 7 | Interface, Packaging & Demo | `docker compose up` works |
| 8 | Portfolio & Launch | *do this one in Claude web chat, not here* |

**Phase 2 is the credibility gate.** If schedule slips, cut Phase 3 sources or
Phase 5 — never Phase 2.
