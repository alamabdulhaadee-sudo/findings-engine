# How to use these plans

Nine documents. One master context file, eight phase briefs.

---

## The pattern for every new chat

```
1. Paste  00-MASTER-CONTEXT.md          (full file)
2. Paste  PHASE-N-....md                (the phase you're on)
3. Add    one paragraph of current state
4. Paste  the kickoff prompt at the bottom of the phase brief
```

That's it. Each phase brief is self-contained and ends with a ready-to-use kickoff
prompt with blanks for your real numbers.

**Do not** paste more than one phase brief per chat. The whole point is bounded
context.

---

## Files

| File | Use |
|---|---|
| `00-MASTER-CONTEXT.md` | **Every chat.** Project thesis, locked stack decisions, data model, repo layout, phase map, metrics list. |
| `PHASE-0-foundation.md` | Repo setup, Pydantic schema, Trivy + Grype connectors, DuckDB |
| `PHASE-1-asset-resolution-dedup.md` | Identity-claim graph, contradiction detection, Tier 1+2 fingerprints |
| `PHASE-2-synthetic-data-eval.md` | **The credibility gate.** Labeled generator + eval harness + failure taxonomy |
| `PHASE-3-source-expansion.md` | Semgrep, Bandit, Checkov, tfsec, Security Hub, Splunk, Sentinel |
| `PHASE-4-semantic-dedup.md` | Blocking, similarity features, classifier, review band, cascade guard |
| `PHASE-5-root-cause-correlation.md` | Issues → remediation actions via shared provenance |
| `PHASE-6-prioritization-scoring.md` | EPSS/KEV intel, explainable factor model, ranking metrics |
| `PHASE-7-interface-packaging.md` | FastAPI, Streamlit, Docker demo, CI |
| `PHASE-8-portfolio-launch.md` | README, DESIGN.md, blog, distribution, resume, interview prep |

---

## Keeping state across chats

Each chat has no memory of the last one. Maintain **one file in your repo**:
`docs/STATE.md`. Update it at the end of every session:

```markdown
# STATE — updated 2026-08-20

## Completed
- Phase 0 ✅  Phase 1 ✅  Phase 2 ✅

## Current numbers
findings 4,127 · issues 1,891 · actions — · sources 2
precision 0.981 · recall 0.643 · F1 0.777
assets: 512 apparent → 187 resolved, 0 false merges

## In progress
Phase 3, sources 1–2 done (Semgrep/Bandit), starting Checkov

## Open problems
- 47 packages where Trivy/Grype names still disagree (see package_aliases.yaml)
- snippet_hash collides on 2 Juice Shop files — investigating

## Decisions made that differ from MASTER-CONTEXT
- Bumped detection time bucket 1h → 4h; recall +6pts, no precision loss
```

Paste the relevant slice of this into each new chat as your "current state"
paragraph. It's the highest-value 30 seconds of every session.

**When a phase chat makes a decision that contradicts MASTER-CONTEXT** — a schema
change, a new dependency — write it into `00-MASTER-CONTEXT.md` immediately.
Otherwise Phase 6 will contradict Phase 3 and you'll lose a session reconciling
them.

---

## Credit efficiency

- **One phase per chat**, sometimes two chats for the bigger phases (1, 3, 4).
- **Ask for the hard part first.** Every kickoff prompt is written this way — get
  the algorithm reviewed before generating the plumbing around it.
- **Don't ask a chat to re-explain the project.** That's what the master context
  is for.
- **Don't relitigate the stack.** Settled in MASTER-CONTEXT §3.
- Phases 0, 2, 6, 7, 8 should each fit comfortably in one session.

---

## If you have to cut scope

Cut in this order:

1. **Phase 3 sources** — drop Sentinel, then Splunk. Four sources still
   demonstrates multi-source correlation.
2. **Phase 5** — root-cause correlation. Painful to lose (it's the
   differentiator) but the project survives without it.
3. **Phase 7 polish** — CLI output plus a good README can carry it.

**Never cut Phase 2.** Without measured accuracy this is an ordinary portfolio
project. With it, it isn't.

---

## Rough calendar

At 10–15 hrs/week: **~11 weeks**. At 20 hrs/week: **~7 weeks**.

Phases 0–2 are the first three weeks and produce the first defensible number. If
you get through Phase 2 and stop, you still have something real to show. Everything
after that increases the ceiling.
