# DESIGN

> The long-form technical writeup. Filled in during Phase 8, but **add notes as
> you go** — the failure stories are much better written the day they happen
> than reconstructed three months later.

Structure this as **problem → attempt → failure → fix → measurement**, not as a
feature tour.

## 1. The two-stage collapse

_Dedup vs. root-cause correlation, and why conflating them produces misleading
reduction ratios._

## 2. Why asset resolution comes first

_Concrete example: the same host under four identifiers._

## 3. Fingerprint design per finding type

_Why version is excluded from the vulnerability fingerprint. Why snippet_hash
beats line numbers. Why detections need time bucketing._

## 4. Blocking

_The O(n²) problem, block key design, pair-completeness vs. reduction-ratio
tradeoff._

## 5. Threshold selection

_The PR curve, the asymmetric cost argument, why the review band exists._

## 6. The cascade problem

_Transitive closure and cohesion checking._

## 7. Scoring

_Why EPSS over CVSS. Why blast radius is log-scaled. Why corroboration is a
confidence factor, not a severity factor._

## 8. Failure taxonomy

_Categories with real examples._

## 9. What I'd do differently

---

## Running notes (append as you go)

### Things that went wrong

_Record these the day they happen. At minimum you want two good stories — the
shared-IP false merge and the version-format missed merge are both excellent._

### Decisions and their justification

_Anything you'd have to defend in an interview._
