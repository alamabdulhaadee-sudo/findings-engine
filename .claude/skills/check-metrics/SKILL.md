---
name: check-metrics
description: Re-run the evaluation harness and report the metric delta versus the last recorded numbers. Use after any change to resolution, dedup, correlation or scoring logic.
allowed-tools: Bash, Read, Edit
---

# Check metrics

1. Read the current numbers from `docs/STATE.md`.
2. Run `fce evaluate --dataset data/synthetic/ --report docs/METRICS.md`.
3. Report a delta table: precision, recall, F1 (per tier and overall), B-cubed
   precision/recall, reduction ratios, review-band volume, runtime per stage.

Then interpret it:

- **Precision dropped** → likely a false-merge source. Pull concrete examples
  from the failure taxonomy and name the probable cause. **If precision is below
  0.93, stop and tell me** — do not raise thresholds to compensate.
- **Recall dropped** → check the unfingerprintable bucket count and the blocking
  pair-completeness figure.
- **Runtime grew superlinearly** → blocking is degrading; report the candidate
  pair count.
- **Nothing moved** → say so plainly rather than finding something to report.

If a change improved metrics by special-casing the synthetic generator's
mutations rather than genuinely improving matching, say so. Tuning to the eval
set measures nothing.
