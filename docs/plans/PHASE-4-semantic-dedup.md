# PHASE 4 — Semantic Deduplication (Tier 3)

**Effort:** ~2 weeks (20–30 hrs) · **Gate:** measurable F1 improvement over Tier 2, review band functioning

---

## Objective

Catch the duplicates that deterministic fingerprinting structurally cannot: the
same problem described in different words by different tools. Do it without
destroying the precision Tier 2 gave you.

**This is the most technically interesting phase and the one you will talk about
most in interviews.** It is also the phase where it is easiest to build something
that appears to work and does not.

---

## The setup

You enter this phase with (roughly) precision 0.98 / recall 0.65 from Tiers 1+2.
The missed merges are, from your Phase 2 failure taxonomy, things like:

- "Outdated OpenSSL package" vs "CVE-2023-0286 in openssl 1.1.1f" — same issue,
  no shared identifier
- "S3 bucket allows public read access" vs "Bucket policy grants s3:GetObject to
  principal *" — same control, unmapped
- "SQL Injection" (Semgrep) vs "Possible SQL injection vector through string-based
  query construction" (Bandit) — same line, different CWE assignment

Your job is to lift recall to ~0.87 while holding precision ≥0.93.

> **Planning input from Phase 2 (measured 2026-08-14, not assumed) — re-scope OSV
> alias resolution.** The setup above assumed Tier 1+2 recall ~0.65 with GHSA↔CVE
> aliasing as the dominant gap. The Phase-2 harness measured otherwise on the real
> deb-heavy corpus: **recall 0.930**, and of the 244 missed dupes the failure
> taxonomy breaks down as **171 `CVE↔DLA/DSA` (Debian), 66 vendor-native-only (no
> advisory id), and only 7 `CVE↔GHSA`.**
>
> Consequence: **OSV alias resolution — scoped assuming GHSA was the dominant gap —
> closes at most the 7 GHSA cases and likely not most of the 171 Debian ones**,
> because Debian DLA/DSA advisories frequently have no clean OSV alias back to a
> CVE. So Phase 4 must **not** treat "add OSV alias lookup" as the recall lever.
> Plan for a Debian-advisory → CVE resolution path (Debian Security Tracker /
> `debian_advisory` mapping, or the DSA/DLA→CVE lists) as a *separate* deterministic
> step, and expect the remaining `unfingerprintable` (66) and Debian-alias residue
> to be what semantic Tier 3 and the review band actually have to carry. Re-derive
> these counts from `fce evaluate` on the Phase-3 (multi-source) corpus before
> committing the alias design — the mix will shift again when rpm/SAST arrive.

> **Planning input from Phase 3 (measured 2026-08-17) — CWE taxonomy divergence is a
> real failure category.** On the real `app/app.py` Semgrep↔Bandit anchor, the
> reformat-invariant `snippet_hash` converges on **all 3** sinks both tools flag on
> the same line, but Tier 2 merges only **1** — because the SAST key includes
> `cwe_ids[0]` and the two tools assign **different CWEs to the same sink**:
> - line 261 SQL injection: Bandit `CWE-89` vs Semgrep `CWE-915`/`CWE-704`
> - line 329 `yaml.load`: Semgrep `CWE-502` vs Bandit `CWE-20`
> - line 141 `md5(password)`: both `CWE-327` → the one that merged.
>
> This is structurally the **same phenomenon as scanner severity divergence and
> `CVE↔DLA/DSA` advisory divergence**: independent tools classify one real finding
> under different taxonomy nodes. It is precision-safe at Tier 2 (a miss, never a
> false merge), so it belongs to the Tier-3 semantic bridge under the review band.
> **Design implication for 4.1 blocking:** add a `sast:{repo}:{file}:{snippet_hash}`
> block that is **NOT** CWE-gated (the `cwe:{repo}:{cwe}` block above cannot pair
> divergent-CWE findings), and let the classifier treat same-statement/different-CWE
> as a strong merge signal. Do **not** simply drop CWE from the Tier-2 key to force
> the merge — that is a deterministic-tier change hiding a taxonomy problem the
> review band should adjudicate.
>
> **The measured miss decomposition now spans four vocabulary-divergence categories**
> (all the same phenomenon — see `docs/DESIGN.md §8`), and Tier 3 must carry each:
> | category | measured | Tier-3 lever |
> |---|---|---|
> | `CVE ↔ DLA/DSA` (Debian) | 171 of 244 vuln misses | Debian-advisory→CVE resolution (deterministic, not OSV) |
> | vendor-native-only (no advisory id) | 66 | title/package similarity + review band |
> | `CVE ↔ GHSA` | 7 | OSV alias lookup |
> | **CWE taxonomy divergence (SAST)** | **2 of 3 shared app.py sinks** | non-CWE-gated `snippet_hash` block + classifier |
>
> Re-derive the first three from `fce evaluate` on the multi-source corpus before
> committing the alias design; the SAST row will grow once juice-shop/NodeGoat
> cross-tool pairs beyond the single-file anchor are labeled.

---

## 4.1 — Blocking (do this first, it is not optional)

Comparing all pairs is O(n²). At 100k findings that is 5 billion comparisons.
Blocking generates only plausible candidate pairs.

```python
def block_keys(f: Finding) -> set[str]:
    """A finding may land in several blocks. Union the candidate pairs."""
    keys = set()
    if f.cve_ids:            keys.add(f"cve:{primary_cve(f)}")
    if f.asset_id:           keys.add(f"asset:{f.asset_id}")
    if f.cwe_ids and f.repo: keys.add(f"cwe:{f.repo}:{primary_cwe(f)}")
    if f.package_name:       keys.add(f"pkg:{f.package_ecosystem}:{f.package_name}")
    if f.control_id:         keys.add(f"ctrl:{f.control_id}")
    if f.mitre_techniques:   keys.add(f"att:{primary_technique(f)}")
    keys.add(f"lsh:{minhash_band(f.title, bands=4)}")   # catch-all
    return keys
```

The MinHash/LSH catch-all band matters: it finds pairs that share no structured
field at all but have similar text. Without it, your recall ceiling is capped by
your structured-field coverage.

**Measure blocking quality explicitly** — this is a real metric most people omit:

- **Pair completeness** = fraction of true duplicate pairs that land in ≥1 shared
  block. Target ≥0.95. Below that, no downstream classifier can save you.
- **Reduction ratio** = candidate pairs / all possible pairs. Target ≤0.001.

Report both in METRICS.md. If completeness is low, add a block key; if reduction
ratio is high, your blocks are too coarse. This tradeoff is a great interview
topic.

---

## 4.2 — Similarity features

For each candidate pair, build a feature vector. **Keep every feature
interpretable** — you need to explain why a merge happened.

```python
@dataclass
class PairFeatures:
    # Lexical (rapidfuzz)
    title_token_set_ratio: float
    title_partial_ratio: float
    desc_token_sort_ratio: float

    # Semantic (sentence-transformers all-MiniLM-L6-v2)
    title_embedding_cosine: float
    desc_embedding_cosine: float

    # Structured agreement
    same_asset: bool
    same_cve: bool
    cve_alias_match: bool          # CVE <-> GHSA via OSV
    same_cwe: bool
    cwe_parent_match: bool         # via CWE hierarchy
    same_package_canonical: bool
    version_range_overlap: bool
    same_control: bool
    same_file: bool
    line_distance: int | None
    same_technique: bool
    time_delta_seconds: float

    # Meta
    same_source: bool              # same-source pairs are LESS likely dupes
    finding_type_match: bool
    both_have_cve: bool
```

**Embed once, cache in DuckDB.** Recomputing embeddings per pair is the single
biggest performance mistake available here. Embed each finding's title and
description at ingest time, store the vectors, and do cosine on lookup.

**`cve_alias_match` earns its keep.** Query OSV.dev to resolve GHSA↔CVE aliases.
It is a small amount of code that closes a whole failure category from your
Phase 2 taxonomy.

**`same_source` is a negative signal.** Two findings from the same tool are less
likely to be cross-tool duplicates — the tool already deduped internally. Let the
classifier learn this rather than hardcoding it.

---

## 4.3 — The classifier

**Start with `LogisticRegression`.** Not because it performs best, but because
its coefficients are directly inspectable and you can print them in your README
as a feature-importance table. That table is a strong artifact.

```python
model = LogisticRegression(class_weight="balanced", max_iter=1000)
model.fit(X_train, y_train)   # y from GroundTruth.duplicate_pairs
```

Training data comes free from Phase 2's labeled generator — this is the payoff for
having built it. Split by *asset* or *repo*, not randomly, so near-identical
findings from the same host don't leak between train and test.

Only move to LightGBM if LR's F1 is materially short of target, and if you do,
add SHAP values so explainability survives. **Record both results.** "LR achieved
0.89 F1; LightGBM reached 0.92 but I kept LR for explainability" is a genuinely
strong engineering-judgment statement.

### Thresholds and the review band

```yaml
# config/thresholds.yaml
tau_high: 0.90    # >= : auto-merge
tau_low:  0.55    # <  : reject
                  # between: route to human review
```

**Choose these from a precision-recall curve, not intuition.** Plot it, pick
`tau_high` at the point where precision crosses 0.95, and put the plot in your
README.

The review band is a product decision, not a hedge. Explain it that way: a false
merge *hides a real vulnerability*, which is far worse than a duplicate reaching
an analyst. Asymmetric costs justify asymmetric thresholds. Target review band
volume <8% of candidate pairs — high enough to catch real ambiguity, low enough
that a human could actually clear it.

---

## 4.4 — Transitive closure and the merge-cascade problem

Tier 3 merges are pairwise, but issues are clusters. If A~B and B~C but A≁C,
naive transitivity merges all three.

**Guard against cascades:**

1. Build a similarity graph on auto-merge pairs
2. Before accepting a component, check **cluster cohesion**: mean pairwise
   similarity across all members, including pairs not directly compared
3. If cohesion < `tau_cohesion` (start at 0.70), do not merge the component —
   split it or route it entirely to review
4. Cap cluster size; a Tier 3 component of 40 findings is almost certainly a bug,
   not a discovery

Log every rejected cascade. These make excellent failure-taxonomy examples and
show a reviewer you anticipated a non-obvious failure mode.

---

## 4.5 — Explainability output

Every Tier 3 merge writes a `MergeDecision` whose evidence supports:

```
$ fce dedupe --explain ISS-4471

Issue ISS-4471: "OpenSSL CVE-2023-0286 (X.400 address type confusion)"
  Asset: i-0a1b2c3d4e (prod-web-04)   Sources: trivy, grype, securityhub

  MERGE TRAIL
  ├─ tier2  FIND-8891 (trivy)  + FIND-9102 (grype)
  │         fingerprint match: asset|CVE-2023-0286|deb|openssl
  ├─ tier3  + FIND-9455 (securityhub)          confidence 0.94
  │         block: cve:CVE-2023-0286
  │         title_cosine 0.81 | same_asset ✓ | same_cve ✓ | pkg_canon ✓
  │         top contributions: same_cve +2.31, same_asset +1.87,
  │                            title_cosine +0.94, same_source −0.42
  └─ REVIEWED  FIND-9871 (prowler)             confidence 0.71  → review band
            reason: same CVE, different package (openssl vs libssl1.1),
                    package alias unconfirmed
```

If you build nothing else in this phase, build this. It is the single most
compelling thing to show in an interview: it demonstrates the ML works *and* that
you did not treat it as a black box.

---

## Acceptance criteria

- [ ] Blocking pair-completeness ≥0.95, reduction ratio ≤0.001, both reported
- [ ] Embeddings cached; no recomputation per pair
- [ ] Classifier trained on Phase 2 labels with asset/repo-level train-test split
- [ ] Precision-recall curve plotted; thresholds justified from it
- [ ] Overall F1 improves materially over Tier 1+2 baseline; precision ≥0.93
- [ ] Review band 3–8% of candidate pairs
- [ ] Cluster-cohesion guard implemented; rejected cascades logged
- [ ] `fce dedupe --explain <issue_id>` produces the merge trail above
- [ ] Feature-importance table in METRICS.md
- [ ] Runtime at 100k findings measured and recorded

## Target numbers

| Metric | Tier 1+2 baseline | Tier 1+2+3 target |
|---|---|---|
| Precision | ~0.98 | ≥0.93 |
| Recall | ~0.65 | ~0.87 |
| F1 | ~0.78 | ~0.90 |
| Review band | n/a | 3–8% |

A precision drop from 0.98 to 0.93 in exchange for +22 points of recall is a
*good* trade, and being able to articulate why is the point.

---

## Traps

- **Do not skip blocking.** The most common failure is a Tier 3 that works on 5k
  findings and dies at 100k.
- **Do not use embeddings alone.** Cosine similarity on titles will happily merge
  two different CVEs in the same package. Structured features carry most of the
  signal; embeddings close the paraphrase gap.
- **Do not random-split train/test.** Findings from one host leak across the split
  and inflate your numbers.
- **Do not chase recall past precision 0.93.** Re-read the asymmetric-cost
  argument. A hidden vulnerability is the worse error.
- **Do not let clusters grow unbounded.** Cohesion-check every component.
- **Do not reach for an LLM.** It would be slower, non-deterministic, unexplainable,
  and would make the whole pipeline unreproducible. If asked in an interview why
  not, that is your answer, and it is a good one.

---

## Kickoff prompt for the Phase 4 chat

> I'm starting Phase 4. Phases 0–3 complete: 6 sources ingesting, asset
> resolution, Tier 1+2 dedup, labeled synthetic generator, eval harness with
> failure taxonomy. Baseline: precision [X], recall [Y], F1 [Z].
>
> My top missed-merge categories from the taxonomy are: [paste them].
>
> Build me:
> 1. `src/fce/dedupe/blocking.py` — the multi-key blocker including a MinHash/LSH
>    catch-all band, plus pair-completeness and reduction-ratio measurement
> 2. `src/fce/dedupe/features.py` — the PairFeatures extractor, with embeddings
>    cached in DuckDB at ingest time rather than computed per pair
> 3. `src/fce/dedupe/tier3_semantic.py` — LogisticRegression classifier, PR-curve
>    based threshold selection, three-way auto-merge / review / reject
> 4. `src/fce/dedupe/cohesion.py` — transitive-closure cascade guard
> 5. `fce dedupe --explain <issue_id>` producing the merge trail format in the brief
>
> Start with blocking and prove pair-completeness before we build the classifier —
> if completeness is low, nothing downstream can recover it.
