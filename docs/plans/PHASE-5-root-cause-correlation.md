# PHASE 5 — Root-Cause Correlation (Issues → Remediation Actions)

**Effort:** ~1.5 weeks (15–20 hrs) · **Gate:** issues collapse into a materially smaller set of actions

---

## Objective

The second collapse, and the one almost no portfolio project reaches.

Deduplication answers *"is this the same problem reported twice?"*
Root-cause correlation answers *"are these different problems with one fix?"*

Forty hosts each carrying the same 12 CVEs are 480 issues — but if all forty were
launched from one AMI, that is **one** remediation action: rebuild the AMI. That
collapse is where the "50:1 reduction" claims in this product category actually
come from, and it is where the analyst value lives.

---

## The conceptual distinction (get this right, it is an interview question)

| | Deduplication | Root-cause correlation |
|---|---|---|
| Question | Same problem, reported twice? | Different problems, one fix? |
| Operates on | Findings | Issues |
| Key | Fingerprint / similarity | Shared provenance |
| Output | Issue | RemediationAction |
| Example | Trivy + Grype both report CVE-X on host A | 40 hosts share base AMI `ami-abc` |

An issue can only belong to **one** remediation action (the cheapest fix that
resolves it). Actions do not overlap. Getting this constraint right prevents
double-counting in Phase 6 scoring.

---

## 5.1 — Root-cause kinds

Implement in this order — the first three carry most of the value:

### 1. Shared base image / AMI

```
Group issues WHERE provenance[BASE_IMAGE_DIGEST] == X
              OR    provenance[AMI_ID] == Y
Condition: the vulnerable package is present in the base layer, not the app layer.
Fix: "Rebuild from patched base image X → X'"
```

**Layer attribution is the hard part.** Trivy reports which layer a package came
from; use it. If the vulnerable package is in the application layer, rebuilding
the base does **not** fix it, and claiming otherwise is exactly the kind of wrong
answer that erodes analyst trust. When layer data is unavailable, mark the action
`confidence: medium` and say so in the explanation.

### 2. Shared IaC module

```
Group issues WHERE provenance[IAC_MODULE] == M AND control_id == C
Fix: "Patch Terraform module M — resolves C across N provisioned resources"
```

The TerraGoat data from Phase 3 gives you this directly. This is the cleanest
demo because the causal chain is fully visible in the repo.

> **Carry-over from Phase 3 — some control-level collapse already happened in Tier
> 2; do not re-collapse it or double-count the reduction (measured 2026-08-17).**
> The misconfiguration fingerprint `(asset, control_id, file, resource)` already
> folds *sibling AVD sub-checks that co-occur on one resource* into one issue,
> because `control_id` is canonical: the 5 AWS S3 public-access AVDs
> (`AVD-AWS-0086/0087/0091/0093/0094`) on one bucket, and the 3 Azure app-service
> auth AVDs (`AVD-AZU-0001/0002/0003`) on one app service, are each already **one
> issue**, not five/three. Concretely this turned 206 raw `(avd, file, resource)`
> tfsec↔Trivy pairs into **170** corroborated issues — that 36-pair reduction is
> *root-cause grouping living inside a Tier-2 key*, and it is already banked.
> Phase 5's job is the **next** level up: grouping distinct `control_id`s across
> resources by shared `IAC_MODULE` (e.g. "patch module M → resolves controls C1..Cn
> across N resources"). If a group-validation or reduction-ratio metric also counts
> the intra-control AVD folding, you will **double-count** the collapse and overstate
> the Phase-5 reduction. Measure Phase-5 reduction as *issues → actions*, starting
> from the already-deduped 170, never from the 206 raw pairs.

### 3. Shared dependency manifest

```
Group issues WHERE provenance[PACKAGE_MANIFEST] == P AND package_canonical == K
Fix: "Bump K from v_old to v_fixed in P — resolves N CVEs"
```

Compute the **minimum version satisfying all CVE fix constraints** across the
group, not just the highest individual fix version. This is a nice touch: one
bump, N CVEs closed, and the version is computed rather than guessed.

### 4. Shared IAM policy / role (stretch)

```
Group issues WHERE the offending policy document hash == H
Fix: "Revise policy H — attached to N roles across M accounts"
```

### 5. Singleton

Everything ungrouped becomes its own action with `root_cause_kind = "single"`.
**Do not force clustering.** Most issues genuinely have no shared cause, and a
system that over-groups is worse than one that under-groups — an analyst who fixes
the "root cause" and finds the issue persisting stops trusting the tool entirely.

---

## 5.2 — Implementation shape

```python
def correlate(issues: list[Issue], assets: dict[str, Asset]) -> list[RemediationAction]:
    """
    1. Build a provenance graph: issue -> provenance claims -> shared-cause nodes
    2. For each root_cause_kind, in precedence order:
         a. group candidate issues
         b. validate the group (see below)
         c. emit RemediationAction, mark member issues as claimed
    3. Unclaimed issues -> singleton actions
    4. Assert: every issue belongs to exactly one action
    """
```

### Precedence when an issue has multiple causes

A CVE could be attributable to both a base image and a lockfile. Resolve by
**which fix actually eliminates it**, then by breadth:

```
base_image > iac_module > package_manifest > iam_policy > single
```

Record the alternatives in the action's metadata. "This is also reachable via the
lockfile, but the base image fix is broader" is genuinely useful analyst context.

### Group validation — the correctness guard

Before emitting an action, verify the fix actually resolves every member:

- **Base image**: vulnerable package must be in a base layer, not app layer
- **IaC module**: the resource must actually be provisioned by that module, not
  merely adjacent in the repo
- **Manifest**: a single version must exist that satisfies all CVE constraints
  simultaneously — if not, split the group

Failures go to `docs/METRICS.md` as an *over-grouping prevented* count. That
number is a quality signal in your favor.

### Blast radius

```python
blast_radius = {
    "issues_resolved": len(action.resolved_issue_ids),
    "assets_affected": len(action.affected_asset_ids),
    "prod_assets": count_by_env(action, "prod"),
    "internet_facing_assets": count_internet_facing(action),
    "max_severity": max(i.severity for i in issues),
    "kev_count": count_kev(issues),
}
```

Phase 6 consumes this directly. `issues_resolved` becomes the log-scaled blast
factor in the risk score.

---

## 5.3 — Evaluation

Phase 2's generator already emits `root_cause_clusters`. Extend the harness:

- **Cluster precision/recall** against ground-truth causes (B-cubed again)
- **Over-grouping rate** — issues assigned to an action whose fix would not
  actually resolve them. This is the dangerous error; keep it near zero.
- **Under-grouping rate** — issues left as singletons that shared a true cause
- **Collapse ratio** — issues → actions

If your generator doesn't yet emit realistic base-image and IaC lineage, go back
and add it. The Phase 2 generator spec includes 8 base AMIs, 6 base images, and 20
IaC modules precisely so this phase is measurable.

---

## 5.4 — Output that makes the value obvious

```
$ fce correlate --top 5

ACT-0012  Rebuild base image  python:3.8-slim → python:3.12-slim
  Resolves 87 issues across 23 assets  (19 prod, 6 internet-facing)
  Includes 4 CISA KEV CVEs · max severity 94
  Confidence: high (all 87 packages confirmed in base layers)
  Alternative: 12 of these are also fixable via requirements.txt bump

ACT-0031  Patch Terraform module modules/s3-static-site
  Resolves 34 issues across 34 assets
  Control: S3_PUBLIC_READ · provisioned by module in 3 environments
  Confidence: high

ACT-0044  Bump Pillow 8.1.2 → 10.3.0 in services/imgproc/requirements.txt
  Resolves 9 CVEs on 4 assets (2 prod)
  Minimum version satisfying all fix constraints: 10.3.0
```

**This output is your demo.** "4,127 findings → 1,891 issues → 214 remediation
actions" is the headline, and the drill-down proves it isn't hand-waving.

---

## Acceptance criteria

- [ ] Root-cause kinds 1–3 implemented; kinds 4–5 at least stubbed
- [ ] Every issue belongs to exactly one action (asserted in tests)
- [ ] Layer attribution implemented for base-image grouping; medium-confidence
      fallback when layer data absent
- [ ] Group validation rejects invalid groups; rejection count reported
- [ ] Minimum-satisfying-version computed for manifest actions
- [ ] Blast radius computed per action
- [ ] Cluster precision/recall measured against generator ground truth
- [ ] Over-grouping rate <2%
- [ ] `fce correlate --top N` produces the output format above
- [ ] Full collapse ratio reported: findings → issues → actions

---

## Traps

- **Do not group on the AMI without checking layers.** An action that claims to fix
  something it doesn't is worse than no action.
- **Do not force everything into a cluster.** Singletons are the honest majority.
- **Do not let one issue belong to two actions.** Double-counting corrupts Phase 6
  scoring and inflates your reduction ratio dishonestly.
- **Do not use the maximum individual fix version** for manifest bumps; compute the
  minimum version satisfying all constraints.
- **Do not claim a reduction ratio that includes asset fan-out** without saying so.
  Collapsing "1 CVE × 200 hosts" is a different and much easier achievement than
  cross-tool semantic dedup. Report them separately; conflating them is exactly the
  vendor-marketing move you should be able to critique in an interview.

---

## Kickoff prompt for the Phase 5 chat

> I'm starting Phase 5. Phases 0–4 complete: 6 sources, asset resolution, 3-tier
> dedup at precision [X] / recall [Y], eval harness. Current state: [N] raw
> findings → [M] issues.
>
> Build me:
> 1. `src/fce/correlate/provenance_graph.py` — issue-to-cause graph
> 2. `src/fce/correlate/rules/` — one module per root-cause kind: base_image (with
>    Trivy layer attribution), iac_module, package_manifest (with
>    minimum-satisfying-version computation), iam_policy stub
> 3. `src/fce/correlate/validator.py` — group validation rejecting invalid groups
> 4. `src/fce/correlate/blast_radius.py`
> 5. Extension to the eval harness: cluster P/R against
>    `GroundTruth.root_cause_clusters`, plus over/under-grouping rates
> 6. `fce correlate --top N` with the output format in the brief
>
> Start with base_image grouping and the layer-attribution logic — that's the one
> where a wrong answer actively misleads an analyst, so I want to review it before
> the rest.
