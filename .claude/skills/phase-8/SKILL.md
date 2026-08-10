---
name: phase-8
description: Phase 8: README, DESIGN.md, blog post, distribution and resume framing. NOTE - this phase is better done in Claude web chat than in Claude Code.
argument-hint: [optional specific task within the phase]
---

# Phase 8 — Portfolio & Launch

## Step 1 — Load context

Read these files before doing anything else:

1. `docs/STATE.md` — current progress, numbers, open problems
2. `docs/plans/PHASE-8-portfolio-launch.md` — the authoritative spec for this phase
3. `docs/plans/00-MASTER-CONTEXT.md` §5 — the data model, if you need it

`CLAUDE.md` is already loaded. Do not re-derive the project or re-pick the stack.

## Step 2 — Confirm the starting point

Tell me in 3–4 lines: what exists now, what this phase adds, and the gate that
ends it. If `docs/STATE.md` shows the previous phase incomplete, say so and ask
before proceeding.

**Gate for this phase:** README, DESIGN.md, and the project published

## Step 3 — Plan the hard part first

**This phase is mostly writing, not code.** Consider doing it in Claude web chat instead, where longer-form drafting and back-and-forth on framing works better. If you stay here, use this session only to generate the Mermaid architecture diagram, verify the repo hygiene checklist, and extract real numbers from docs/METRICS.md for the resume bullets.

**Enter plan mode and propose the approach for this before writing any code.**
Wait for my approval. Do not generate the surrounding plumbing first — if the
core algorithm is wrong, the plumbing is wasted.

Start with: **extracting the real numbers from docs/METRICS.md so the resume bullets are not placeholders**

## Step 4 — Build

Follow the brief's step order. For each unit of work:

- Write the implementation and its tests together
- Property tests (Hypothesis) for anything in `resolve/`, `dedupe/`, `correlate/`
- Run `make lint && make test` before moving on
- Check the brief's **Traps** section — those are real failure modes, not padding

If $ARGUMENTS names a specific task, do only that task within this phase.

## Step 5 — Verify against the acceptance criteria

Walk the brief's acceptance-criteria checklist explicitly and report pass/fail on
each. Do not claim the phase is done with items unchecked.

If this phase is 2 or later, run `fce evaluate` and report the metric delta
versus the numbers in `docs/STATE.md`. **If precision dropped below 0.93, stop
and tell me the cause** — do not compensate by raising thresholds.

## Step 6 — Update state

Rewrite `docs/STATE.md`:

- move this phase to Completed if the gate passed
- update the current numbers block
- list open problems discovered
- record any decision that differs from `CLAUDE.md`, and update `CLAUDE.md` too
