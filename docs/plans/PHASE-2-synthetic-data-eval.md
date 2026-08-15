# PHASE 2 — Synthetic Data & Evaluation Harness

**Effort:** ~1 week (12–18 hrs) · **Gate:** a real confusion matrix prints

> **This is the credibility gate of the entire project.** Without it you have a
> demo. With it you have an engineering artifact. If the schedule slips, cut
> Phase 3 or Phase 5 — never this one.

---

## Objective

Two things:

1. A **labeled synthetic finding generator** that amplifies real scanner output to
   realistic volume while emitting ground-truth duplicate pairs and root-cause
   clusters.
2. An **evaluation harness** that measures dedup and asset resolution against
   those labels and prints precision / recall / F1 / B-cubed / reduction ratio.

The output of this phase is the number that goes on your resume.

---

## Part A — Labeled synthetic generator

### Why synthetic at all

Real scanner output gives you authenticity but not scale, and — critically — no
labels. You cannot compute recall without knowing which pairs *should* have
merged. The generator solves both, provided it is honest about what it is.

### Design

```python
def generate(
    real_findings: list[Finding],   # templates from Phase 0/1
    n_assets: int = 500,
    n_repos: int = 40,
    n_iac_modules: int = 20,
    n_base_images: int = 8,
    duplicate_rate: float = 0.35,
    hard_negative_rate: float = 0.15,
    seed: int = 42,
) -> tuple[list[Finding], GroundTruth]: ...

class GroundTruth(BaseModel):
    duplicate_pairs: set[tuple[str, str]]      # finding_id pairs that ARE dupes
    asset_truth: dict[str, str]                # finding_id -> true asset_id
    root_cause_clusters: dict[str, list[str]]  # cause -> issue member ids
    hard_negative_pairs: set[tuple[str, str]]  # look similar, are NOT dupes
    priority_labels: dict[str, int]            # issue_id -> analyst rank (Phase 6)
```

`seed` is mandatory. Reproducibility is the point.

### The synthetic asset inventory

Build a plausible fleet, because realistic structure is what makes root-cause
clustering testable in Phase 5:

- 500 hosts across `prod` / `staging` / `dev`, criticality 1–5
- 8 base AMIs — hosts inherit one; **findings from the same AMI are a
  root-cause cluster**
- 6 container base images with digests; services inherit one
- 40 repos, each mapped to 1–3 services
- 20 IaC modules, each provisioning 5–40 resources
- ~15% of assets internet-facing, concentrated in a plausible tier

### Identifier drift — the core of the generator

For each synthetic asset, generate a **set** of identifiers, then have each source
emit a *different subset*. This is what makes asset resolution non-trivial:

| Source | Emits |
|---|---|
| Cloud posture | `aws_instance_id`, `aws_arn` |
| EDR-style alerts | `hostname`, `mac_address` |
| SIEM alerts | `private_ip` only |
| Container scanner | `container_image_digest` |
| SAST | `repo_url` |

Add realistic corruption: hostname case variation, FQDN vs short name, trailing
dots, IPs reassigned across assets **outside** the time window (should not merge)
and **inside** it (should merge).

### Duplicate injection — controlled variation

For each finding selected for duplication, emit a variant with 1–4 mutations:

- Paraphrased title (maintain a template bank per finding type — do not use an LLM
  at generation time; you want determinism)
- Different severity label
- `CVE-X` in one, the aliased `GHSA-Y` in the other
- Timestamp offset within the correlation window
- Different but equivalent package name form — **case/normalization only**
  (`Pillow` / `pillow`), which `canonicalize_package` folds. **NOTE (corrected
  2026-08-14):** the original example `libssl1.1` / `openssl` is **wrong** — Phase 0
  measured sibling binaries as *distinct* packages, so merging them is a false
  merge (P5). They belong in **hard negatives**, not here.
- Version format difference (`1.1.1f` / `1.1.1f-1ubuntu2.19`)
- Different source attribution

Every emitted variant records its partner in `duplicate_pairs`.

> **Validate the generator against real labeled pairs.** Phase 0 captured **11
> real, OSV-verified GHSA/CVE duplicate pairs** from production PyPI scans
> (`data/fixtures/known_duplicate_pairs.csv`; `pip`/`setuptools`/`wheel`, Trivy
> reports the CVE, Grype the GHSA alias). These are ground truth the generator did
> not invent, so use them to keep the synthetic `CVE-X` ↔ `GHSA-Y` mutation
> honest: the generator's aliasing should **reproduce this pattern** — same asset,
> same package/version, differing only in advisory scheme, non-positional — and
> the harness should confirm the deterministic tiers miss these (they will, until
> Phase 4) exactly as they miss the real 11. If the synthetic GHSA/CVE pairs are
> easier to catch than the real ones, the mutation is too clean (see Traps).

### Hard negatives — the part people skip

Without these, your precision number is meaningless. Generate pairs that look
similar but genuinely differ:

- Same CVE, **different asset** (most common false-merge cause)
- **Sibling binaries** built from one source (`openssl` / `libssl1.1`) on the same
  asset — genuinely distinct packages (Phase 0, P5); must NOT merge
- Same package + CVE across ecosystems (`jinja2` pypi vs deb) — distinct packages
- Same package on one asset but **two different CVEs** — distinct issues
- Same CWE, same repo, **adjacent line, different sink**
- Same control ID, **different cloud account**
- Same package + CVE, but one is `dev` dependency and one is `prod`
- Same rule, **different time bucket** (beyond the correlation window)
- Same hostname string on **two genuinely different assets** in different
  environments

Record all of these in `hard_negative_pairs`.

### Honesty requirements

- Ship the generator in the repo
- README states the real/synthetic split explicitly (target ~30/70)
- README states that metrics are measured on synthetic-amplified data and would
  need re-validation on production data

That disclosure *strengthens* the project. A reviewer who sees you volunteer the
limitation trusts the number more.

---

## Part B — Evaluation harness

### Metrics to implement

**Pairwise dedup** — for every pair the system merged or considered:

```
TP: pair in duplicate_pairs AND merged
FP: pair not in duplicate_pairs AND merged      <-- the dangerous one
FN: pair in duplicate_pairs AND not merged
precision = TP/(TP+FP)   recall = TP/(TP+FN)   F1
```

Report **per tier** and overall. Per-tier is what lets you say "Tier 2 is
0.99 precision, Tier 3 is 0.91" — much more informative than one blended number.

**B-cubed precision/recall** — cluster-level. Use this rather than Adjusted Rand
Index; B-cubed handles singleton clusters correctly, which matters enormously here
since most findings are unique.

```python
def bcubed(pred_clusters, true_clusters) -> tuple[float, float]:
    """For each item: precision = |pred ∩ true| / |pred|,
                      recall    = |pred ∩ true| / |true|. Average over items."""
```

**Asset resolution**: apparent → resolved count, false-merge count (two true
assets in one predicted asset), false-split count, and B-cubed over assets.

**Reduction ratio**: `raw → issues → actions`, each stage reported separately.

**Review band volume**: % of pairs in the uncertain band (Phase 4). Target <8%.

**Runtime**: wall-clock per stage at 10k and 100k findings. Cheap to capture,
and a real engineering signal.

### Failure taxonomy — the highest-value output

Do not just print numbers. Categorize and sample the failures:

```
FALSE MERGES (12 total)
  weak_claim_bridge         7   e.g. shared private_ip across DHCP reassignment
  package_alias_overreach   3   e.g. openssl <-> libssl merged across ecosystems
  snippet_hash_collision    2

MISSED MERGES (31 total)
  version_format_divergence 14
  paraphrase_beyond_thresh   9
  cve_ghsa_alias_missing     5
  control_id_unmapped        3

  [3 concrete examples printed per category, with the offending field values]
```

This table is what you screenshot for the README, discuss in the blog post, and
walk through in an interview. Building it is the difference between "I got 0.94"
and "I got 0.94, and here is precisely what the remaining 6% is."

### Deliverables (Part B)

- `src/fce/evaluate/metrics.py` — pairwise, B-cubed, reduction, ranking stubs
- `src/fce/evaluate/harness.py` — run pipeline, compare to truth, report
- `src/fce/evaluate/taxonomy.py` — failure categorization
- `fce evaluate --dataset data/synthetic/ --report docs/METRICS.md`
- `docs/METRICS.md` — regenerated, committed

---

## Acceptance criteria

- [ ] `fce synth --assets 500 --findings 20000 --seed 42` produces findings +
      a labels file, reproducibly
- [ ] `fce evaluate` prints precision, recall, F1 per tier and overall
- [ ] B-cubed precision/recall computed for both issues and assets
- [ ] Failure taxonomy prints with ≥3 concrete examples per category
- [ ] `docs/METRICS.md` is auto-generated and committed
- [ ] Re-running with the same seed reproduces identical metrics exactly
- [ ] Hard negatives are ≥15% of generated pairs and you can show the system
      correctly refuses them

## Expected numbers at this stage (Tier 1+2 only)

- Pairwise precision: **0.97–0.99** — deterministic fingerprints should almost
  never false-merge. If precision is below 0.95, you have a real bug; find it.
- Pairwise recall: **0.55–0.75** — deterministic matching *should* miss the
  paraphrased and format-divergent cases. That gap is exactly what Phase 4 exists
  to close, and having the number now makes Phase 4's improvement measurable.

A low recall here is not failure — it is your baseline. Record it.

---

## Traps

- **Do not tune fingerprints to the generator.** If you make the generator's
  mutations exactly the ones your fingerprints already handle, you have measured
  nothing. Write the mutation list *before* looking at your Tier 2 code, and
  include mutations you know will fail.
- **Do not let synthetic data replace real.** Keep the real Trivy/Grype findings
  in the corpus and report metrics on the combined set.
- **Do not use ARI for cluster quality.** It behaves badly with many singletons.
- **Do not report a single blended F1.** Per-tier is the informative view.
- **Do not skip hard negatives** to make precision look better. That is the one
  choice that would make the whole project dishonest.

---

## Kickoff prompt for the Phase 2 chat

> I'm starting Phase 2. Phases 0–1 are complete: ingestion from Trivy and Grype,
> asset resolution via claim graph with contradiction detection, and Tier 1+2
> deterministic dedup. Current reduction ratio: [X:1] on [N] real findings.
>
> Build me:
> 1. `src/fce/synth/generator.py` — seeded labeled synthetic generator per the
>    brief: synthetic fleet with 8 base AMIs / 6 base images / 40 repos / 20 IaC
>    modules, per-source identifier drift, controlled duplicate mutations, and
>    hard negatives. Emits a `GroundTruth` object.
> 2. `src/fce/evaluate/metrics.py` — pairwise P/R/F1 per tier, B-cubed precision
>    and recall, reduction ratios, asset false-merge/false-split counts.
> 3. `src/fce/evaluate/taxonomy.py` — failure categorization with concrete
>    examples printed per category.
> 4. `src/fce/evaluate/harness.py` + `fce evaluate` writing `docs/METRICS.md`.
>
> Write the generator's mutation list first and show it to me before implementing,
> so I can confirm it includes cases I know my Tier 2 fingerprints will miss.
