---
name: phase-5
description: Phase 5: grouping issues into remediation actions by shared provenance - base image, AMI, IaC module, dependency manifest - plus group validation and blast radius. Use when collapsing issues into actions.
argument-hint: [optional specific task within the phase]
---

# Phase 5 — Root-Cause Correlation

## Step 1 — Load context

Read these files before doing anything else:

1. `docs/STATE.md` — current progress, numbers, open problems
2. `docs/plans/PHASE-5-root-cause-correlation.md` — the authoritative spec for this phase
3. `docs/plans/00-MASTER-CONTEXT.md` §5 — the data model, if you need it

`CLAUDE.md` is already loaded. Do not re-derive the project or re-pick the stack.

## Step 2 — Confirm the starting point

Tell me in 3–4 lines: what exists now, what this phase adds, and the gate that
ends it. If `docs/STATE.md` shows the previous phase incomplete, say so and ask
before proceeding.

**Gate for this phase:** issues collapse into a materially smaller set of actions, over-grouping rate <2%, every issue in exactly one action

## Step 3 — Plan the hard part first

The hard part is **layer attribution for base-image grouping**. If the vulnerable package sits in the application layer, rebuilding the base image does NOT fix it, and claiming otherwise actively misleads an analyst. Group validation must reject invalid groups rather than over-cluster.

**Enter plan mode and propose the approach for this before writing any code.**
Wait for my approval. Do not generate the surrounding plumbing first — if the
core algorithm is wrong, the plumbing is wasted.

Start with: **the base_image rule and its layer-attribution logic — a wrong answer here misleads an analyst, so I want to review it first**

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
