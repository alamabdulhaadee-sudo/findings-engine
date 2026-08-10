# PHASE 8 — Documentation, Portfolio & Launch

**Effort:** ~1 week (10–15 hrs) · **Gate:** README, DESIGN.md, and the project published

---

## Objective

Convert a working system into something that gets you interviews.

**Blunt truth:** 90% of people who ever encounter this project will read only the
README, and most for under 60 seconds. The engineering is done; this phase is
about making it legible. It is worth as much as any two build phases.

---

## 8.1 — Naming and legal (30 min, do it first)

- Pick a neutral name. Not Silk, not Silk-anything, nothing evoking any vendor.
  Candidates: **Confluence, Coalesce, Braid, Weft, Reduce, Sift, Converge**.
- Check PyPI and GitHub for collisions.
- MIT or Apache-2.0 license.
- One line in the README: *"An independent implementation of a well-documented
  security-industry concept. Not affiliated with or derived from any vendor's
  product."*

Reimplementing a publicly described concept is entirely legitimate. Trading on
someone else's identity is not. The distinction takes one sentence to make.

---

## 8.2 — The README (4 hrs — the highest-leverage writing you will do)

Exact order. Do not rearrange; this sequence is optimized for a 60-second scan.

1. **One sentence** — what it does
2. **Badges** — CI passing, precision ≥0.93, license, Python version
3. **The funnel, as text, above the fold:**
   ```
   4,127 findings  →  1,891 issues  →  214 remediation actions
   6 sources          2.18:1            8.8:1              19.3:1 total
   ```
4. **The metrics table** — precision, recall, F1 per tier; B-cubed; review band
5. **Demo GIF** (<5 MB)
6. **Quickstart** — `git clone && make demo`, three lines, no credentials
7. **Architecture diagram** — Mermaid, renders natively on GitHub
8. **How it works** — 5 short paragraphs, one per stage
9. **The hard part** — asset entity resolution. Half a page. This is where you
   show your reasoning, not your output.
10. **Limitations & what would break at scale** — see below
11. **Data sources & how to reproduce**
12. **Out of scope** — the explicit list
13. **License & disclaimer**

### The limitations section is not a weakness

It is the strongest maturity signal in the whole repo. Write it honestly:

- Metrics are measured on real findings amplified with labeled synthetic data
  (~30/70 split); production data would require re-tuning
- Asset resolution relies on identity claims being present; sources emitting only
  weak claims degrade it
- Control mapping covers ~80% of misconfiguration findings; the tail is unmapped
- Semantic dedup is tuned to this corpus and would need per-environment threshold
  calibration
- Single-machine batch; no streaming, no horizontal scale
- Ownership assignment is CODEOWNERS-based, not learned

Every one of these is a thing an interviewer might otherwise "catch" you on.
Volunteering them converts a potential gotcha into evidence of judgment.

---

## 8.3 — DESIGN.md (4 hrs)

The long-form technical writeup. Structure it as **problem → attempt → failure →
fix → measurement**, not as a feature tour.

Sections:

1. **The two-stage collapse** — dedup vs. root-cause correlation, and why
   conflating them produces misleading reduction ratios
2. **Why asset resolution comes first** — with a concrete example of the same host
   under four identifiers
3. **Fingerprint design per finding type** — why version is excluded from the vuln
   fingerprint, why snippet_hash beats line numbers, why detections need time
   bucketing
4. **Blocking** — the O(n²) problem, block key design, pair-completeness vs.
   reduction-ratio tradeoff
5. **Threshold selection** — the PR curve, the asymmetric cost argument, why the
   review band exists
6. **The cascade problem** — transitive closure and cohesion checking
7. **Scoring** — why EPSS over CVSS, why blast radius is log-scaled, why
   corroboration is confidence rather than severity
8. **Failure taxonomy** — the categories, with real examples
9. **What I'd do differently**

**Include at least two things that went wrong and how you diagnosed them.** A
writeup with no failures reads as either dishonest or as work that was never hard.
The DHCP-reassignment false merge and the version-format missed merge are both
excellent, real stories.

---

## 8.4 — The blog post (3 hrs)

One post. Not a tutorial — a findings report.

Title along the lines of: *"Deduplicating security findings across six tools: what
actually worked."*

Structure:

- Open with the concrete problem (4,127 findings, 6 tools, massive overlap)
- The insight that dedup is downstream of asset identity
- A specific failure — the shared-IP false merge — and how you found it
- The precision/recall tradeoff and why you chose precision
- The metrics, including what you *didn't* achieve
- Link to the repo

**Practitioner-written failure analysis travels much further than "I built a
thing."** Lead with the technical finding.

Publish on your own site, dev.to, or Medium. Cross-post the technical core to
`docs/DESIGN.md` so the repo is self-contained.

---

## 8.5 — Distribution

In descending order of leverage:

**1. Newsletters (highest ROI, do this first).** Email
**Detection Engineering Weekly** (Zack Allen) and **tl;dr sec** (Clint Gibler).
Both actively feature community projects and both are read by precisely the people
who hire for these roles. Short email: one line on what it does, the metrics, the
link. This single action can outperform everything else combined.

**2. LinkedIn.** The funnel screenshot as an image, three sentences, link. Post
Tuesday or Wednesday morning. Don't tag anyone. Let it travel or not.

**3. Reddit.** r/blueteamsec, r/detectionengineering, r/cybersecurity. Receptive
to substantive tooling, hostile to self-promotion that isn't. Lead with the
technical finding ("here's what I learned deduplicating across 6 tools"), not the
repo link.

**4. OCSF community** (Slack + GitHub). A working multi-source OCSF normalizer
with published accuracy is directly useful to them.

**5. Awesome-lists.** PRs into awesome-security, awesome-detection-engineering,
awesome-threat-detection. Low effort, durable inbound.

**6. BSides CFP.** Local BSides are approachable and a talk titled *"I
deduplicated 4,000 security findings and here's what broke"* would get accepted.
A conference talk on your resume changes how the entire application reads.

---

## 8.6 — Extract a standalone package (2 hrs, high ROI)

Publish one component to PyPI on its own:

- **`ocsf-normalize`** — the multi-source → OCSF mapper, or
- **`findings-synth`** — the labeled synthetic generator

Standalone utilities get adopted at rates whole platforms don't. And "maintains a
package with N downloads" is independently verifiable in a way a portfolio repo
isn't. The generator in particular fills a real gap — there is no good public
labeled dataset for security-findings dedup.

---

## 8.7 — Resume and interview prep

### Header

> **Security Findings Correlation Engine** — Python, OCSF, DuckDB, scikit-learn, Splunk/Sentinel/AWS
> Multi-source pipeline that normalizes findings from 6 security tools, resolves them to a
> unified asset graph, and produces a deduplicated, risk-ranked remediation queue with
> published accuracy metrics.

### STAR bullets — fill in YOUR measured numbers

> **Cut alert volume [X]:1 by building a three-tier deduplication engine** across 6
> heterogeneous sources (Splunk, Microsoft Sentinel/KQL, AWS Security Hub, Trivy, Semgrep,
> Prowler). Designed per-class canonical fingerprints and a blocked similarity classifier;
> validated at **[P] precision / [R] recall against a [N]-pair labeled ground-truth set**
> I constructed, with a confidence band routing ambiguous pairs to human review rather than
> auto-merging.

> **Eliminated the asset-identity problem that blocks cross-tool correlation** by building
> an entity-resolution layer unifying conflicting identifiers (instance ID, ARN, hostname,
> IP, container digest) via an identity-claim graph with contradiction detection. Reduced
> [A] apparent assets to [B] real ones with every merge traceable to its evidence.

> **Reduced [N] raw findings to [K] ranked remediation actions** by grouping issues on
> shared root cause (base AMI, container base image, IaC module) and scoring on a
> decomposable model combining EPSS, CISA KEV, exposure, asset criticality, blast radius,
> and compensating controls. Every ranking emits per-factor contributions and a
> plain-language justification.

### The 3-minute walkthrough — rehearse this out loud

Problem → architecture → the one hard thing (asset resolution) → metrics → what
you'd do differently. Have the confusion matrix and two concrete failure cases at
your fingertips.

### Questions to have crisp answers for

| Question | Where your answer lives |
|---|---|
| "Would this work on real enterprise data?" | Limitations section — answer specifically, not defensively |
| "Why not just use an LLM?" | Determinism, explainability, reproducibility, cost |
| "How do you know it works?" | The eval harness. Walk the confusion matrix. |
| "What's the hardest bug you hit?" | The DHCP false merge |
| "Why precision over recall?" | A false merge hides a real vulnerability |
| "Why EPSS over CVSS?" | Observed exploitation vs. theoretical severity |
| "What would you build next?" | Ownership inference, reachability analysis |

**"Would this hold up in production?"** is the question that decides the
interview. The right answer is *"probably not without retuning — here's
specifically what I'd expect to break and why"*, delivered immediately. A
confident yes is the wrong answer and they will know it.

---

## Acceptance criteria

- [ ] Neutral name, license, disclaimer
- [ ] README follows the exact section order; funnel + metrics above the fold
- [ ] Limitations section written honestly
- [ ] DESIGN.md includes ≥2 real failures and how they were diagnosed
- [ ] Blog post published
- [ ] Emailed both newsletters
- [ ] Posted to LinkedIn and ≥1 subreddit
- [ ] ≥1 awesome-list PR opened
- [ ] Standalone package on PyPI
- [ ] Resume bullets updated with real measured numbers
- [ ] 3-minute walkthrough rehearsed aloud

---

## Traps

- **Do not bury the metrics.** Above the fold or they don't exist.
- **Do not write a tutorial.** Nobody wants your setup instructions; they want your
  findings.
- **Do not omit limitations.** It reads as inexperience, not confidence.
- **Do not inflate the resume numbers.** Anyone who cares will ask you to walk the
  confusion matrix, and you will be walking a real one or a fabricated one.
- **Do not conflate reduction ratios.** Asset fan-out collapse and cross-tool
  semantic dedup are different achievements. Report separately — critiquing the
  conflation is itself a good interview moment.
- **Do not spam.** One substantive post per venue.

---

## Kickoff prompt for the Phase 8 chat

> I'm starting Phase 8. The project is complete and working: [paste your funnel
> numbers and metrics]. Docker demo runs clean, CI is green.
>
> Help me with:
> 1. A README following the exact section order in the brief, with my real numbers
> 2. A Mermaid architecture diagram for the README
> 3. `docs/DESIGN.md` structured as problem → attempt → failure → fix → measurement.
>    My two best failure stories are: [describe them]
> 4. A blog post drafted as a findings report, not a tutorial
> 5. Short pitch emails to Detection Engineering Weekly and tl;dr sec
> 6. Final resume bullets with my actual measured numbers
>
> Start with the README. Be ruthless about what goes above the fold — assume 60
> seconds of attention.
