# Normalization notes — Trivy vs Grype

Scanned 2026-08-10. Primary image: `python:3.8-slim`
Digest: `python@sha256:1d52838af602b4b5a831beb13a0e4d073280665ea7be7f69ce2382f29c5a613f`
Cross-checked: `node:14`, `ubuntu:18.04`

---

## Summary of findings

Three results, each of which changes a Phase 0 design decision:

1. **Package name aliases: measured zero.** The obvious first measurement
   suggested 50+ aliases. All were measurement artifacts, and acting on them
   would have caused false merges.
2. **Severity disagreement: 49% of matched pairs.** Decomposes into 83
   vocabulary, 9 missing-data, and 88 genuine — with Grype escalating 85 times
   and de-escalating 3.
3. **Trivy silently returns zero findings on end-of-life images.** No error, no
   warning in the JSON body. A pipeline treating zero findings as clean would
   mark a vulnerable image safe.

---

## Coverage

| | Trivy | Grype |
|---|---|---|
| Unique CVEs | 221 | 264 |
| Total finding rows | 388 | 431 |
| Rows per CVE | 1.76 | 1.63 |

Overlap: 203 shared CVEs, 18 Trivy-only, 61 Grype-only.

Two consequences:

1. **A CVE appears multiple times per image**, once per affected package. The
   Tier 2 vulnerability fingerprint must be
   `(asset_id, cve_id, ecosystem, package_canonical)`. Keying on
   `(asset_id, cve_id)` alone would wrongly collapse distinct findings.
2. **Neither scanner sees everything.** 61 Grype-only CVEs is a large gap,
   likely source-package and GHSA-tracked entries Trivy skips.

---

## Field mapping

| Concept | Trivy path | Grype path | Match |
|---|---|---|---|
| CVE ID | `.Results[].Vulnerabilities[].VulnerabilityID` | `.matches[].vulnerability.id` | Yes, identical format |
| Package name | `.PkgName` | `.artifact.name` | Yes — measured 100% agreement |
| Installed version | `.InstalledVersion` | `.artifact.version` | Yes |
| Fixed version | `.FixedVersion` (string) | `.vulnerability.fix.versions` (array) | No — type mismatch |
| Severity | `.Severity` | `.vulnerability.severity` | No — casing, vocabulary, and judgement |
| Ecosystem | no direct field; infer from `.Results[].Type` or `.PkgID` | `.artifact.type` (`deb`) | Derived on Trivy side |
| Image digest | `.Metadata.RepoDigests` | `.source.target.repoDigests` | Yes — **STRONG identity claim** |
| Scan viability | `.Metadata.OS.EOSL` | no equivalent | **Trivy only — must be captured** |

---

## Package names that disagree

**Measured answer: zero.**

Restricting to unambiguous 1:1 (CVE, version) groups — where each tool reports
exactly one package, so no cross-product is possible — gives **120 comparable
groups and 0 name mismatches** on python:3.8-slim.

| Image | Base | 1:1 groups | Mismatches |
|---|---|---|---|
| python:3.8-slim | Debian 12 (Bookworm) | 120 | 0 |
| node:14 | Debian 10 (Buster) | 46 | 0 |
| ubuntu:18.04 | Ubuntu 18.04 | 0 | n/a — see below |

166 comparable groups across two Debian releases, zero disagreements.

### Three measurements, two of them wrong

**Attempt 1 — join on CVE alone.** ~110 apparent aliases, including
bidirectional pairs (`bsdutils -> libblkid1` *and* its reverse) and absurdities
like `libexpat1 -> python`. Cross-product artifact: one CVE affecting 7
util-linux packages on each side yields 49 rows, 42 spurious.

**Attempt 2 — join on (CVE, version).** Still 997 rows against 369 real pairs.
Version does not disambiguate, because every binary package built from one
Debian source package carries the *same* version — all seven util-linux binaries
are `2.38.1-5+deb12u1`.

**Attempt 3 — restrict to 1:1 cardinality.** Compare only where each tool
reports exactly one package for a (CVE, version). The only formulation where a
name difference unambiguously means "same package, two names." Result: none.

### What the apparent aliases actually were

`openssl -> libssl3` appeared 30 times in *each* direction. That symmetry is
diagnostic — both tools report **both** packages. Debian ships `openssl` (CLI)
and `libssl3` (shared library) as separate binaries from one source package, and
both are genuinely affected. Two real findings, not one under two names.

Same pattern for the krb5 cluster (`libgssapi-krb5-2`, `libk5crypto3`,
`libkrb5-3`, `libkrb5support0`), PAM, ncurses, util-linux, and gcc — sibling
binaries from a shared source, correctly reported by both scanners.

### Consequences

**`canonicalize_package` must not over-merge.** Aliasing `openssl` to `libssl3`
would be a **false merge** — it deletes a real finding on a real package. With
zero aliases evidenced across 166 groups, `config/package_aliases.yaml` starts
**empty** for `deb`.

The function still needs case folding, PEP 503 normalization for PyPI, npm
scoped packages, and Maven `groupId:artifactId`. **PyPI is now partly measured:**
the 11 real `pip` / `setuptools` / `wheel` pairs above confirm Trivy's
`python-pkg` and Grype's `python` both canonicalize to `pypi`, and the names agree
1:1 across both tools. The PEP 503 *separator* transform (`-_.` collapsing) is
still not exercised — these three names contain no separators — so it stays
unit-tested only. npm scoping and Maven coordinates remain **unmeasured** until
Phase 3, and should be marked as such rather than assumed correct.

**Where source-package grouping does belong: Phase 5.** "Upgrade the openssl
source package" resolves findings across `openssl` and `libssl3` in one action.
That is issues collapsing into a remediation action — not findings collapsing
into an issue. The two-stage distinction this project rests on, visible in real
data on day one.

---

## Vulnerability ID aliasing: GHSA vs CVE — 11 real labeled duplicate pairs

On the PyPI layer of the scanned images (`pip`, `setuptools`, `wheel`), Trivy and
Grype report the **same vulnerability under different advisory schemes**: Trivy
emits the CVE, Grype emits the GitHub advisory (GHSA). Resolved through OSV
(`osv.dev`), **all 11 GHSA IDs map to a CVE that is present in the Trivy set —
11/11, no orphans, no hard negatives.** The pairing is *non-positional*
(`GHSA-4xh5-x5gv-qwph` maps to the *second* pip CVE, not the first), so it can
only be recovered by alias lookup, never by row order.

These are the project's first **real, labeled duplicate pairs** — genuine
same-vulnerability / same-package / same-asset findings that differ only in
advisory scheme. They live in `data/fixtures/known_duplicate_pairs.csv` and are
pinned by `tests/test_known_duplicate_pairs.py`.

| Package | Version | Trivy (CVE) | Grype (GHSA) → OSV-resolved CVE |
|---|---|---|---|
| pip | 23.0.1 | CVE-2023-5752 | GHSA-mq26-g339-26xf → CVE-2023-5752 |
| pip | 23.0.1 | CVE-2025-8869 | GHSA-4xh5-x5gv-qwph → CVE-2025-8869 |
| pip | 23.0.1 | CVE-2026-1703 | GHSA-6vgw-5pg2-w6jp → CVE-2026-1703 |
| pip | 23.0.1 | CVE-2026-3219 | GHSA-58qw-9mgm-455v → CVE-2026-3219 |
| pip | 23.0.1 | CVE-2026-6357 | GHSA-jp4c-xjxw-mgf9 → CVE-2026-6357 |
| pip | 23.0.1 | CVE-2026-8643 | GHSA-wf93-45jw-7689 → CVE-2026-8643 |
| setuptools | 57.5.0 | CVE-2022-40897 | GHSA-r9hx-vwmv-q579 → CVE-2022-40897 |
| setuptools | 57.5.0 | CVE-2024-6345 | GHSA-cx63-2mw6-8hw5 → CVE-2024-6345 |
| setuptools | 57.5.0 | CVE-2025-47273 | GHSA-5rjg-fvgr-3xxf → CVE-2025-47273 |
| setuptools | 57.5.0 | CVE-2026-59890 | GHSA-h35f-9h28-mq5c → CVE-2026-59890 |
| wheel | 0.44.0 | CVE-2026-24049 | GHSA-8rrh-rw8j-w5fx → CVE-2026-24049 |

### Four schemes per vulnerability — normalize to a canonical ID, don't pair schemes

OSV returns more than the CVE. For a single vulnerability it typically lists
**four alias schemes** — CVE, GHSA, **PYSEC**, and **BIT** — all pointing at one
underlying advisory. Pairwise-matching schemes (CVE↔GHSA, then CVE↔PYSEC, then
GHSA↔PYSEC, …) is O(schemes²) and brittle. **Phase 4 must resolve every advisory
id to a single canonical vulnerability id** (via the OSV alias set) and key on
*that*, rather than enumerating scheme-to-scheme pairs.

### Why Tier 2 does not merge these today — and why that is correct for Phase 0

The Tier 2 fingerprint keys on `(asset_id, cve_id, ecosystem, package_canonical)`
using the scanner's **primary advisory id** (`Finding.vuln_id`). Trivy's `pip`
finding fingerprints on `CVE-2023-5752`; Grype's on `GHSA-mq26-g339-26xf`.
Different advisory id → different fingerprint → **the pair does not merge.** That
is the intended Phase 0 behaviour: there is no alias resolution here, and adding
one would be probabilistic before deterministic (P4). Closing this gap is Phase
4's job, via OSV alias resolution to a canonical id. The gap is pinned by an
`xfail(strict)` test that will begin passing — and must then have its marker
removed — when Phase 4 lands.

---

## Severity

Three distinct problems.

**1. Casing.** `HIGH` vs `High`. Trivial, but a naive string compare fails.

**2. Vocabulary.** Grype emits a `Negligible` tier Trivy never produces.

| Severity | Trivy | Grype |
|---|---|---|
| Critical | 10 | 19 |
| High | 65 | 120 |
| Medium | 157 | 172 |
| Low | 145 | 19 |
| Negligible | — | 85 |
| Unknown | 11 | 16 |

**3. Genuine disagreement.** Measured on matched `(CVE, package)` pairs:
**369 compared, 180 disagree (49%)**.

| Trivy -> Grype | Count | Class |
|---|---|---|
| LOW -> NEGLIGIBLE | 83 | vocabulary artifact |
| MEDIUM -> HIGH | 34 | genuine escalation |
| LOW -> MEDIUM | 27 | genuine escalation |
| LOW -> HIGH | 15 | genuine escalation |
| HIGH -> UNKNOWN | 8 | missing data in Grype |
| MEDIUM -> CRITICAL | 5 | genuine escalation |
| LOW -> CRITICAL | 2 | genuine escalation |
| HIGH -> CRITICAL | 2 | genuine escalation |
| UNKNOWN -> HIGH | 1 | missing data in Trivy |
| MEDIUM -> NEGLIGIBLE | 1 | genuine de-escalation |
| MEDIUM -> LOW | 1 | genuine de-escalation |
| HIGH -> MEDIUM | 1 | genuine de-escalation |

Decomposed: **83 vocabulary + 9 missing-data + 88 genuine = 180**. The genuine
cases are strongly asymmetric — Grype escalates 85 times, de-escalates 3.

**Why this matters.** Running Trivy alone would leave **56 findings rated LOW or
MEDIUM that Grype rates HIGH or CRITICAL** (34 + 15 + 5 + 2).

**Measurement note.** An earlier attempt joined on CVE ID alone and reported 522
disagreements — more than the 203 shared CVEs. Cross-product artifact again.
Joining on `(CVE, package)` gives the real figure of 369 pairs.

---

## Scan viability: Trivy silently reports nothing on EOL images

On `ubuntu:18.04`, **Trivy reported 0 CVEs while Grype reported 131.**

Trivy flags the image `EOSL` (end of service life — Ubuntu 18.04 left standard
support in April 2023) and stops vulnerability detection for unsupported
distros. Grype has no equivalent behaviour.

**This is the strongest argument in these notes for multi-source ingestion.**
Not "one tool finds more" but "one tool can silently find *nothing*" — no error,
no warning in the JSON body, just an empty result on a demonstrably vulnerable
image. A pipeline treating zero findings as clean would mark it safe.

Implications:

- **Zero findings from a source is not evidence of zero risk.** The ingestion
  layer must distinguish "scanned, nothing found" from "not meaningfully
  scanned," and capture `Metadata.OS.EOSL` rather than discarding it.
- Corroboration must be asymmetric. A finding present in one source and absent
  from another is weak evidence of a false positive, because the second source
  may not have been looking at all.
- Per-source coverage belongs in the Phase 2 metrics, not just accuracy.

---

## Implications for Phase 0

**`canonicalize_package(name, ecosystem)`**
- **Measured: 0 aliases needed for deb** across 166 1:1 groups on two Debian
  releases. `package_aliases.yaml` starts empty. Do not seed with
  plausible-looking pairs — `openssl`/`libssl3` and the util-linux siblings are
  distinct packages, and merging them is a false merge.
- **PyPI ecosystem convergence (`python-pkg` / `python` → `pypi`) and name
  agreement are now measured** on the 11 real `pip` / `setuptools` / `wheel`
  pairs above (0 aliases needed — the names agree 1:1 across tools). Still
  **unmeasured** on real cross-tool data until Phase 3: the PEP 503 separator
  transform (no separator-bearing PyPI names in this set), npm scoping, and Maven
  coordinates. Case folding is exercised everywhere.
- Ecosystem is explicit in Grype (`.artifact.type`), derived in Trivy from
  `.Results[].Type` — the connector must supply it.
- **Baseline: 166 groups, 100% agreement. The >=90% gate is already met for deb.**
  The real risk is the fingerprint keeping sibling packages **apart**. Test
  explicitly: `openssl` and `libssl3` under one CVE must produce **two** issues.

**`normalize/severity.py`**
- Case-fold before mapping; add `NEGLIGIBLE -> 10`
- Preserve `severity_native` verbatim, per source. Never collapse to one value.
- **`UNKNOWN` is missing data, not low severity.** 8 findings Trivy rates HIGH
  are UNKNOWN in Grype; scoring those low would silently hide them. Fall back to
  CVSS where available, otherwise mark imputed and surface that in the output.
- Prefer CVSS base score x10 when present — source-independent, sidesteps the
  disagreement entirely.
- Issue-level severity = max across sources, but **retain the spread**. Phase 6
  should treat cross-source agreement as a confidence signal.

**Connector coverage semantics.** Trivy's `Metadata.OS.EOSL` must be captured,
not dropped. An EOSL scan is not a clean scan. The store needs a per-(source,
asset) scan-outcome record — scanned / skipped / partial — so downstream code
can never infer safety from an absence of findings.

**Fixed version.** Trivy string vs Grype array; normalize to a list. Empty
`FixedVersion` means no fix available — a distinct state from unknown.

**Identity claim.** Image digest is present in both and globally unique ->
`IdentityClaim(kind=CONTAINER_IMAGE_DIGEST, strength=STRONG)`. This proves both
scanners examined the same asset and is what Phase 1's resolver is built on.

**Version exclusion.** Versions agree here, but this is Debian with two tools.
Keep version out of the fingerprint regardless — distro suffixes (`1.1.1f` vs
`1.1.1f-1ubuntu2.19`) will diverge on other images, and including version
guarantees missed merges.

---

## Methodology note

Three separate measurements in this exercise produced confidently wrong answers,
all from under-specified join keys — and in the alias case, the wrong answer
pointed toward a fix (50+ aliases) that would have caused false merges and
deleted real findings.

This is exactly the failure mode the deduplication engine must avoid, and the
reason the vulnerability fingerprint keys on
`(asset_id, cve_id, ecosystem, package_canonical)` rather than CVE alone. It is
also the argument for Phase 2's evaluation harness: an unmeasured engine would
have shipped the first answer and looked like it was working.