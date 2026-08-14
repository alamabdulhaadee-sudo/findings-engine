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

**2026-08-12 — "Verified" on a scratch DB where the bug was structurally
invisible (Phase 1).** Phase 1 was reported gate-passed on numbers from a fresh
scratch DB (`FCE_DB=/tmp/...`, `rm -f`'d and recreated), not the default
`data/fce.duckdb`. The numbers were real CLI output, but the fresh DB dodged a
store bug that broke the real path. `merge_decisions` gained `tier`/`merged` via
`ALTER TABLE ADD COLUMN`, which **appends columns at the end** → a Phase-0-created
DB has order `(decision_id, doc, tier, merged)`. The positional
`INSERT ... VALUES (?,?,?,?)` then sent the tier string `"identity"` into the JSON
`doc` column → `ConversionException`, `fce resolve` persisted nothing, and
`fce dedupe` reported "No asset graph." A **fresh DB is built by `CREATE TABLE`
with the correct column order, so the `ALTER` migration never runs and the bug is
structurally impossible to hit there.** Verifying on a hand-made fresh DB tested
the one environment where the defect cannot appear.
- **Fix:** every INSERT into a migratable table names its columns; never rely on
  positional order once `ALTER ADD COLUMN` is in play.
- **Test:** `test_replace_resolution_survives_phase0_schema_migration` reproduces
  the hostile column order against a real connection (failing before, passing
  after). Unit tests on `:memory:`/fresh DBs would never have caught it.
- **Lesson (now a CLAUDE.md rule):** acceptance criteria are verified against the
  default `data/fce.duckdb` through the actual CLI, including the upgrade-in-place
  migration path — never a scratch or in-memory DB. And always state which DB a
  reported number came from.

### Decisions and their justification

_Anything you'd have to defend in an interview._

**`asset_id` = hash of the STRONG claim set, not of the primary claim
(2026-08-12).** First cut hashed only the strongest claim. That collided: two
distinct resolved components whose sole identity was the same reused weak IP (kept
apart on purpose by the corroboration/time-window rules) hashed to the same id, so
the ID scheme silently merged what the resolver had refused — precisely the class
of false merge property 5 exists to prevent. Hashing the whole strong claim set is
collision-free (two components can't share a strong value without having merged) at
the cost of ID stability when an asset later accrues a *new* strong identifier
(reference churn, tolerable because resolve recomputes downstream every run). Chose
collision-freedom over stability; a durable stable-alias mechanism is deferred to
Phase 3, when multi-kind strong claims first make the churn observable.
