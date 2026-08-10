# PHASE 7 — Interface, Packaging & Demo

**Effort:** ~1 week (10–15 hrs) · **Gate:** a stranger runs `docker compose up` and sees the value in 60 seconds

---

## Objective

Make the engine legible to someone who will spend 90 seconds on it.

**Framing that matters:** the UI is not the product. Its only job is to make the
correlation and prioritization work *visible*. A beautiful interface over a shallow
engine is the exact failure mode this project exists to avoid — but an excellent
engine nobody can run is equally worthless.

Budget one week. If you find yourself on day 4 picking colors, stop.

---

## 7.1 — FastAPI layer (3 hrs)

Thin. It reads DuckDB and serves JSON. No business logic.

```
GET  /api/actions?sort=risk&limit=50&filter=kev
GET  /api/actions/{action_id}          -> full decomposition + member issues
GET  /api/issues/{issue_id}            -> merge trail + member findings
GET  /api/assets/{asset_id}            -> identity claims + resolution provenance
GET  /api/review-queue                 -> Tier 3 uncertain-band pairs
POST /api/review/{pair_id}             -> analyst verdict (feeds Phase 8 stretch)
GET  /api/metrics                      -> live pipeline metrics
GET  /api/stats                        -> the funnel numbers
```

Pydantic models are already your response schemas — free OpenAPI docs at `/docs`,
which is itself a nice thing for a reviewer to stumble into.

---

## 7.2 — Streamlit UI (6 hrs)

Five pages. Resist adding a sixth.

### Page 1 — The Funnel (the landing page)

The single most important screen. It must communicate the whole thesis instantly:

```
   4,127 findings   →   1,891 issues   →   214 remediation actions
      6 sources          2.18:1 dedup        8.8:1 correlation
                                             19.3:1 total

   Precision 0.94  ·  Recall 0.87  ·  F1 0.90  ·  Review band 5.2%
```

Sankey diagram beneath (Plotly) showing flow from each source through issues into
actions. This screenshot goes in your README and your LinkedIn post.

### Page 2 — Remediation Queue

Sorted table of actions. Columns: rank, score, fix description, issues resolved,
assets affected, prod/internet-facing counts, KEV badge, confidence.

Click a row → expand to the full factor decomposition, the plain-language
explanation, and the member issue list. **The expansion is the point** — it proves
the ranking isn't arbitrary.

### Page 3 — Issue Detail / Merge Trail

The `--explain` output from Phase 4, rendered. Tree view of which findings merged,
at what tier, with what evidence and confidence. Show the raw payloads side by
side for the merged findings — a reviewer seeing "these two really are the same
thing, described completely differently" is the moment the project lands.

### Page 4 — Review Queue

The Tier 3 uncertain band. Two findings side by side, similarity features listed,
Merge / Not a duplicate / Skip buttons. Verdicts persist to DuckDB.

This page does real work: it demonstrates you designed for human-in-the-loop
rather than pretending the classifier is perfect, and it sets up the Phase 8
retraining stretch goal.

### Page 5 — Metrics

Live rendering of METRICS.md: per-tier P/R/F1, B-cubed, the failure taxonomy
table, PR curve, feature importances, sensitivity analysis, runtime by stage.

**Most portfolio projects have no metrics page at all.** Having one is
disproportionately persuasive.

---

## 7.3 — Docker packaging (3 hrs)

```yaml
# docker-compose.yml
services:
  fce:
    build: .
    ports: ["8000:8000", "8501:8501"]
    volumes: ["./data:/app/data"]
    environment:
      FCE_MODE: demo          # replay fixtures, no credentials needed
```

**Multi-stage Dockerfile.** Pre-download the MiniLM model into the image — a
first-run download during someone's evaluation is a bad experience.

**The demo seed script** is the critical piece:

```bash
fce demo-seed    # ingest committed fixtures → resolve → dedupe →
                 # correlate → score → done, ~60s
```

Must run with **zero credentials and zero network access**. Commit the fixtures
(trimmed to a few MB) and a cached intel snapshot. Anyone who clones the repo gets
a fully working system.

### `make demo`

```makefile
demo:
	docker compose up -d
	@echo "UI:      http://localhost:8501"
	@echo "API docs: http://localhost:8000/docs"
```

---

## 7.4 — CI (1 hr)

GitHub Actions on every push: ruff, mypy, pytest, then `fce demo-seed && fce evaluate`
against fixtures with an assertion that precision hasn't regressed below a floor.

**A CI badge showing precision ≥0.93 on every commit is a genuinely uncommon thing
for a portfolio project to have.** It converts your metrics from a claim into a
continuously verified property. Add the badge to the README.

---

## 7.5 — Recording the demo (2 hrs)

**A 90-second screen recording, no voiceover, captions only.** Loom or asciinema.

```
0:00  Terminal: fce demo-seed          (fast-forwarded)
0:15  Funnel page: 4,127 → 1,891 → 214
0:30  Queue: top action, expand the score decomposition
0:50  Issue detail: two findings from different tools, merged, evidence shown
1:10  Review queue: an ambiguous pair, showing it was NOT auto-merged
1:25  Metrics page: confusion matrix + failure taxonomy
```

Embed as a GIF in the README (compress hard — under 5 MB, or GitHub won't
autoplay it smoothly).

---

## Acceptance criteria

- [ ] `docker compose up` works on a clean machine with no credentials
- [ ] `fce demo-seed` completes in under 2 minutes
- [ ] All five Streamlit pages functional
- [ ] Funnel page communicates the thesis without explanation
- [ ] Merge trail viewable for any issue
- [ ] Review queue persists analyst verdicts
- [ ] FastAPI `/docs` renders
- [ ] CI runs tests + eval with a precision-regression gate
- [ ] Demo GIF under 5 MB embedded in README
- [ ] Someone unfamiliar can go from `git clone` to seeing the queue in <5 minutes

---

## Traps

- **Do not build in React.** Streamlit gets you all five pages in a day. If UI
  craft is part of your pitch, do it in Phase 8 as a stretch — not now.
- **Do not require credentials for the demo.** The single biggest adoption killer.
- **Do not skip the funnel page.** It is the screenshot that does your marketing.
- **Do not let the demo take five minutes to seed.** Pre-compute what you can.
- **Do not add charts that don't inform a decision.** Every visual should answer a
  question an analyst would actually ask.
- **Do not spend day 4 on styling.** Ship it.

---

## Kickoff prompt for the Phase 7 chat

> I'm starting Phase 7. Phases 0–6 complete: full pipeline from 6 sources through
> asset resolution, 3-tier dedup, root-cause correlation, and explainable scoring.
> Current numbers: [N findings → M issues → K actions], precision [X], recall [Y].
>
> Build me:
> 1. `src/fce/api/` — FastAPI serving the endpoints in the brief, reading DuckDB,
>    no business logic
> 2. `src/fce/ui/` — Streamlit, five pages: Funnel (with Plotly Sankey), Queue,
>    Issue Detail / merge trail, Review Queue with persisted verdicts, Metrics
> 3. Multi-stage Dockerfile with the MiniLM model pre-downloaded, plus
>    docker-compose.yml and a Makefile with a `demo` target
> 4. `fce demo-seed` — full pipeline from committed fixtures, no credentials, no
>    network, under 2 minutes
> 5. GitHub Actions workflow: ruff, mypy, pytest, then eval with a
>    precision-regression gate
>
> Start with the Funnel page — it's the screenshot that carries the whole project,
> so I want to get it right before building the rest.
