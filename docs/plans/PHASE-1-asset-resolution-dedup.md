# PHASE 1 — Asset Entity Resolution & Deterministic Dedup

**Effort:** ~2 weeks (20–30 hrs) · **Gate:** reduction ratio reported, zero false merges on strong claims

---

## Objective

Build the load-bearing layer. Resolve findings to canonical assets via an
identity-claim graph, then collapse findings into issues using exact match
(Tier 1) and deterministic fingerprints (Tier 2).

This is the phase that makes the project real. Everything downstream — semantic
dedup, root-cause correlation, blast-radius scoring — is meaningless without a
correct asset graph.

---

## Part A — Asset entity resolution

### The problem

The same host appears as `i-0abc123` in AWS Config, `WIN-SRV-04` in Defender,
`10.0.4.12` in a Splunk alert, and an ARN in Security Hub. Until those are one
asset, every downstream count is wrong.

### The algorithm

Build a graph where nodes are `(claim_kind, claim_value)` pairs plus finding IDs,
draw edges between claims co-observed on the same finding, then take connected
components. Each component is a candidate asset.

```python
def resolve_assets(findings: list[Finding]) -> tuple[list[Asset], list[MergeDecision]]:
    """
    1. Build claim graph:
         - node per (kind, normalized_value)
         - edge between every pair of claims co-occurring on one finding
    2. Weight edges: STRONG-STRONG = merge; STRONG-WEAK = merge;
       WEAK-WEAK = merge only if corroborated by >= 2 independent findings
       from different sources
    3. Detect contradictions BEFORE committing (see below)
    4. Connected components -> Asset
    5. asset_id = stable hash of the strongest claim, by kind precedence
    6. Emit a MergeDecision per merged pair with the evidence
    """
```

### Claim strength precedence

Used both for merge eligibility and for picking `primary_identifier`:

```
STRONG: aws_instance_id, aws_arn, k8s_uid, container_image_digest,
        mac_address, cloud_resource_id, repo_url
WEAK:   hostname, fqdn, private_ip, public_ip
```

### Contradiction detection — do not skip this

A merge is **refused** if the resulting component would contain two distinct
values of the same STRONG kind. Two different `aws_instance_id`s cannot be one
host. When this fires:

1. Do not merge
2. Log a `MergeDecision(merged=False, evidence={"contradiction": ...})`
3. Surface it in `fce resolve --report`

Contradictions almost always mean a weak claim caused a bad bridge — typically an
IP address reused by DHCP across two machines. Finding these is the point.

### Time-windowing weak claims

Private IPs are reused. A `private_ip` claim only bridges two findings if their
`last_seen` timestamps fall within a configurable window (default 24h). Put this
in `config/resolution.yaml`. This one rule prevents a large class of false merges
and is a great thing to be able to explain in an interview.

### Asset typing

Infer `asset_type` from the dominant claim kinds:
`container_image_digest → container` · `repo_url → repo` ·
`aws_instance_id|mac|hostname → host` · `aws_arn` (non-instance) → `cloud_resource`.

Assets of different types must never merge, even on a shared weak claim. A repo
and a host are not the same entity.

### Deliverables (Part A)

- `src/fce/resolve/claim_graph.py` — graph construction
- `src/fce/resolve/resolver.py` — components, contradiction detection, Asset build
- `src/fce/resolve/report.py` — resolution report
- `fce resolve` and `fce resolve --report`

---

## Part B — Tier 1 & Tier 2 deduplication

### Tier 1 — exact

Key: `(source, source_native_id)`. Collapses re-ingested scans of the same target.
Trivially cheap, run always, expect a large reduction if you scan repeatedly.

### Tier 2 — deterministic fingerprints

**One fingerprint function per finding type.** They have genuinely different
identity semantics; a single universal fingerprint is the most common design
mistake in this space.

```python
def fingerprint(f: Finding, asset_id: str) -> str:
    match f.finding_type:
        case VULNERABILITY:
            # NOT installed_version — scanners disagree on version strings
            key = (asset_id, primary_cve(f), f.package_ecosystem,
                   f.package_name)          # already canonicalized in Phase 0
        case MISCONFIGURATION:
            key = (asset_id, f.control_id)  # canonicalized via controls_map.yaml
        case SAST:
            key = (f.repo, f.file_path, primary_cwe(f), f.snippet_hash)
        case DETECTION:
            key = (asset_id, primary_technique(f), f.rule_family,
                   time_bucket(f.first_seen, hours=1))
        case SECRET:
            key = (f.repo, f.file_path, f.rule_id, f.snippet_hash[:16])
    return sha256("|".join(str(k or "") for k in key))
```

**Design notes worth defending in an interview:**

- **Version excluded from the vuln fingerprint.** Trivy says `1.1.1f-1ubuntu2.19`,
  Grype says `1.1.1f`. Including version guarantees a missed merge. Version lives
  in metadata; the *issue* is "this asset has this CVE in this package."
- **`snippet_hash` not line number.** Line numbers shift when a file is edited
  above the finding. Hash the normalized code (whitespace collapsed, identifiers
  optionally alpha-renamed) so the same vulnerability survives a refactor.
- **Time bucketing for detections.** The same alert firing repeatedly within an
  hour is one issue, not sixty. Bucket size is configurable and is a real tuning
  decision.
- **Control ID canonicalization** needs `config/controls_map.yaml`: Prowler,
  Checkov, tfsec, and Security Hub all have different IDs for "S3 bucket allows
  public read." Map them to an internal control key. Start with the ~40 controls
  your scanners actually produce; do not attempt a complete mapping.

### Issue construction

When findings collapse into an `Issue`:

- `canonical_title` — pick from the source with the richest description, do not
  concatenate
- `contributing_sources` — the distinct source list
- `corroboration_count` — **distinct sources**, not finding count. Two tools
  independently agreeing is strong signal for Phase 6 scoring; one tool
  reporting twice is not.
- `severity_normalized` — take the max, but retain the spread. Disagreement
  between scanners is itself informative.
- `merge_decisions` — every collapse, with evidence

### Deliverables (Part B)

- `src/fce/dedupe/tier1_exact.py`
- `src/fce/dedupe/tier2_fingerprint.py`
- `src/fce/dedupe/issue_builder.py`
- `config/controls_map.yaml`
- `fce dedupe --tier 1,2`

---

## Property tests (Hypothesis) — write these, they catch real bugs

```
1. Idempotence:      dedupe(dedupe(X)) == dedupe(X)
2. Commutativity:    dedupe(shuffle(X)) produces identical issue clusters
3. Conservation:     every input finding appears in exactly one issue
4. No cross-asset:   no issue spans two asset_ids (except SAST, which is
                     repo-scoped by design — assert that exception explicitly)
5. Strong-claim safety: two findings with contradicting STRONG claims of the
                     same kind never share an asset_id
```

Property 5 is your false-merge guard, and property 2 catches order-dependence
bugs that are otherwise nearly invisible.

---

## Acceptance criteria

- [ ] `fce resolve` produces a resolved asset count materially lower than the
      apparent count, with a printed before/after
- [ ] Contradiction report is non-empty and each entry is explainable
- [ ] `fce dedupe --tier 1,2` reports raw findings → issues with a reduction ratio
- [ ] Trivy and Grype findings for the same CVE on the same image land in **one**
      issue with `corroboration_count == 2`
- [ ] All five property tests pass
- [ ] Every `Issue` has a complete `merge_decisions` trail — you can answer
      "why did these merge?" for any issue
- [ ] `fce dedupe --explain <issue_id>` prints the merge evidence

## Expected numbers (sanity check)

From ~4,000 Trivy+Grype findings across 3 images:
- Tier 1 reduction: small unless you re-scanned (~1.0–1.2:1)
- Tier 2 reduction: **~1.8–2.2:1** — most shared CVEs should merge
- If Tier 2 gives you less than 1.5:1, your package canonicalization is broken.
  Go back to Phase 0.6 rather than papering over it in Tier 3.

---

## Traps

- **Do not merge on hostname alone.** `localhost`, `ip-10-0-1-5`, and short
  Windows names collide constantly. Weak claims need corroboration.
- **Do not let a shared IP bridge a prod and a dev host.** Time-window it.
- **Do not fingerprint on version.** The single most common cause of missed merges.
- **Do not build Tier 3 yet.** If merges are missing, first ask whether Tier 2
  should have caught them. Semantic matching is not a fix for bad canonicalization.
- **Do not silently drop findings that fingerprint to nothing** (missing CVE and
  missing control ID, e.g.). Route them to a `unfingerprintable` bucket and count
  them — that count is a real quality metric.

---

## Kickoff prompt for the Phase 1 chat

> I'm starting Phase 1. Phase 0 is complete: I have a working `fce ingest` loading
> Trivy and Grype output into DuckDB with normalized packages, severity, and
> identity claims. Current state: [N findings, M distinct CVEs, K shared].
>
> Build me:
> 1. `src/fce/resolve/` — claim graph construction with NetworkX, connected
>    components, STRONG/WEAK edge rules, time-windowed weak claims, and
>    contradiction detection that refuses merges creating conflicting strong
>    identifiers. Emit MergeDecision records with evidence.
> 2. `src/fce/dedupe/tier1_exact.py` and `tier2_fingerprint.py` with a separate
>    fingerprint function per FindingType as specified in the brief.
> 3. `src/fce/dedupe/issue_builder.py` producing Issue objects with
>    corroboration_count as distinct-source count.
> 4. `config/controls_map.yaml` seeded with the controls my scanners emit.
> 5. The five Hypothesis property tests.
> 6. `fce resolve --report` and `fce dedupe --explain <issue_id>`.
>
> Start with the resolver — show me the contradiction detection logic before
> building the rest, since that's the part I most need to get right.
