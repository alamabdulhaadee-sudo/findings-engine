# PHASE 6 — Prioritization & Explainable Scoring

**Effort:** ~1 week (12–15 hrs) · **Gate:** ranked queue where every rank is explainable

---

## Objective

Turn the remediation actions from Phase 5 into a ranked queue an analyst would
actually work top-down, where every position is defensible.

The differentiator is **explainability by construction**. Anyone can multiply CVSS
by a criticality number. The valuable artifact is a score that decomposes into
named factors with visible contributions, backed by live threat intelligence.

---

## 6.1 — Threat intelligence clients

All free, all plain HTTP. Cache in DuckDB; never call per-finding.

| Source | Endpoint | Auth | Refresh |
|---|---|---|---|
| **EPSS** (FIRST) | `api.first.org/data/v1/epss?cve=...` | none | daily |
| **CISA KEV** | `cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | none | daily, whole file |
| **NVD 2.0** | `services.nvd.nist.gov/rest/json/cves/2.0` | free key | weekly |
| **OSV.dev** | `api.osv.dev/v1/query` | none | on demand |

```bash
fce enrich --intel epss,kev,nvd
```

**Batch EPSS requests** — the API accepts comma-separated CVE lists, up to ~100
per call. Requesting one at a time will take hours and get you rate-limited.

**Handle missing gracefully.** Not every CVE has an EPSS score, and non-CVE
findings (misconfigurations, SAST) have none at all. Fall back to a
type-appropriate default and **mark the factor as imputed** in the explanation.
An honest "no exploit data available for this finding type" beats a fabricated
number, and a reviewer will notice which one you chose.

---

## 6.2 — The scoring model

Configurable in `config/scoring.yaml` — never hardcoded. Being able to say
"weights are configurable and here is the sensitivity analysis" is worth a lot.

```yaml
factors:
  threat:
    weight: 0.30
    inputs:
      epss_percentile:      { weight: 0.5 }
      cisa_kev_member:      { weight: 0.4, boolean_value: 1.0 }
      cvss_base:            { weight: 0.1 }
  exposure:
    weight: 0.20
    inputs:
      internet_facing:      { weight: 0.5 }
      auth_required:        { weight: 0.3, inverted: true }
      network_reachable:    { weight: 0.2 }
  asset:
    weight: 0.20
    inputs:
      environment:          { weight: 0.4, map: {prod: 1.0, staging: 0.5, dev: 0.2} }
      criticality:          { weight: 0.4 }
      data_classification:  { weight: 0.2, map: {restricted: 1.0, internal: 0.5, public: 0.2} }
  blast_radius:
    weight: 0.15
    inputs:
      issues_resolved:      { weight: 0.6, scale: log }
      prod_assets_affected: { weight: 0.4, scale: log }
  confidence:
    weight: 0.15
    inputs:
      corroboration_count:  { weight: 0.7, scale: log }
      merge_confidence:     { weight: 0.3 }

modifiers:
  compensating_controls:
    waf_present:        0.85     # multiplier
    edr_present:        0.90
    not_network_reachable: 0.60
    patch_scheduled:    0.75
```

### Design points worth defending

**Blast radius is log-scaled, not linear.** An action fixing 200 issues is not
200× more important than one fixing 1. Log scaling reflects diminishing returns
and prevents a single mega-cluster from monopolizing the top of the queue.

**Corroboration is a confidence factor, not a severity factor.** Three tools
agreeing doesn't make a vulnerability worse — it makes you more certain it's real.
Those are different things and conflating them is a common error.

**Compensating controls are multiplicative dampeners, never additive.** A WAF in
front of a vulnerable endpoint reduces risk proportionally; it doesn't subtract a
fixed number of points. And it never reduces risk to zero — floor the multiplier.

**EPSS over CVSS as the primary threat input.** CVSS measures theoretical
severity; EPSS measures observed exploitation probability. For prioritization,
"will this actually be exploited" beats "how bad would it be if it were."
CVSS stays as a low-weight input for cases where EPSS is unavailable. Being able
to articulate this distinction is a strong signal in a detection-role interview.

**KEV is close to an override.** A KEV-listed CVE on a production internet-facing
asset should be near the top essentially regardless of other factors. Consider a
floor rather than just a weight, and document the choice either way.

---

## 6.3 — Factor contribution output

Every score emits its decomposition:

```python
class ScoreResult(BaseModel):
    score: float                            # 0-100
    factor_contributions: dict[str, float]  # points contributed, sums to score
    inputs_used: dict[str, Any]             # raw values before weighting
    imputed_factors: list[str]              # where data was missing
    modifiers_applied: dict[str, float]
    explanation: str
```

Contributions must **sum to the score**. If they don't, your model has an
untracked term — find it. This is a good invariant to assert in a test.

### The explanation string

Template-generated from the top contributors — deterministic, no LLM:

```
Ranked #3 (score 87.4). Primary drivers: CVE-2023-0286 is in the CISA KEV
catalog (+18.2) with an EPSS percentile of 0.94 (+14.1); 19 of 23 affected
assets are production (+12.8); 6 are internet-facing (+11.3). This single fix
resolves 87 issues (+9.7). Score reduced 15% because a WAF is present on the
affected tier. EPSS unavailable for 12 of 87 member issues (imputed at type
median).
```

That last sentence — volunteering the imputation — is what makes the whole thing
credible.

---

## 6.4 — Ranking evaluation

Phase 2's generator emits `priority_labels`. Extend the harness:

- **precision@10** — of the top 10 ranked actions, how many are in the true top 10?
- **NDCG@20** — position-weighted ranking quality
- **Kendall's tau** — overall rank correlation
- **KEV placement** — what rank does the highest KEV+prod+internet-facing action
  land at? Should be top-5. If it isn't, your weights are wrong.

### Sensitivity analysis — do this, it is cheap and impressive

Perturb each factor weight ±25% and measure the change in top-10 composition.
Report which factors the ranking is most sensitive to. This tells you (and a
reviewer) whether the model is robust or balanced on a knife's edge, and it is
the kind of analysis that separates engineering from configuration.

```
Weight sensitivity (change in top-10 membership at ±25%):
  threat.epss_percentile      4 positions changed
  asset.environment           3
  blast_radius.issues         2
  confidence.corroboration    0     <-- effectively inert; consider removing
```

A factor that changes nothing is dead weight. Cutting it is a good decision to be
able to narrate.

---

## 6.5 — Alternative views

Same scores, different sorts — one line of code each, and it demonstrates you
understand that "priority" is context-dependent:

```bash
fce score --top 20                      # default risk ranking
fce score --sort efficiency             # issues_resolved / effort
fce score --filter internet_facing      # exposed assets only
fce score --filter kev                  # KEV catalog only
fce score --explain ACT-0012            # full decomposition
```

`--sort efficiency` is a genuinely useful view: "what gives me the most risk
reduction per unit of work" is the question a remediation team actually asks, and
it is a different ordering from pure risk.

---

## Acceptance criteria

- [ ] EPSS, KEV, NVD, OSV clients with DuckDB caching and batched requests
- [ ] Weights fully externalized in `config/scoring.yaml`
- [ ] `factor_contributions` sums to `score` (asserted in tests)
- [ ] Imputed factors tracked and surfaced in the explanation
- [ ] Compensating-control modifiers multiplicative with a floor
- [ ] Template-generated explanation, no LLM, deterministic
- [ ] precision@10, NDCG@20, Kendall's tau measured against ground truth
- [ ] Sensitivity analysis table in METRICS.md
- [ ] KEV + prod + internet-facing action lands in the top 5
- [ ] All alternative views work

---

## Traps

- **Do not build a black box.** If you cannot explain rank #3, the phase failed.
- **Do not fabricate missing intel.** Impute, mark it, say so.
- **Do not make compensating controls additive**, and never let them zero a score.
- **Do not weight CVSS above EPSS.** Know why, and be able to say it.
- **Do not scale blast radius linearly.** One cluster will eat the top 20.
- **Do not skip sensitivity analysis.** It is an hour of work and one of the
  strongest things in the whole README.
- **Do not hardcode weights in Python.** Config file, always.

---

## Kickoff prompt for the Phase 6 chat

> I'm starting Phase 6. Phases 0–5 complete: 6 sources, asset resolution, 3-tier
> dedup, root-cause correlation. Current state: [N] findings → [M] issues →
> [K] remediation actions with blast radius computed.
>
> Build me:
> 1. `src/fce/score/intel/` — EPSS (batched), CISA KEV (full-file), NVD, OSV
>    clients with DuckDB caching and graceful missing-data handling
> 2. `config/scoring.yaml` per the brief
> 3. `src/fce/score/model.py` — factor computation where contributions sum to the
>    score, log-scaled blast radius, multiplicative floored control modifiers,
>    imputation tracking
> 4. `src/fce/score/explain.py` — deterministic template-generated explanation
> 5. Ranking metrics in the eval harness: precision@10, NDCG@20, Kendall's tau
> 6. `src/fce/score/sensitivity.py` — ±25% weight perturbation analysis
> 7. `fce score` with `--top`, `--sort efficiency`, `--filter`, `--explain`
>
> Start with the scoring model and the contributions-sum-to-score invariant, since
> everything else depends on that being right.
