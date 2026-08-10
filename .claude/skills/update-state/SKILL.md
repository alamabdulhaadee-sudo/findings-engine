---
name: update-state
description: Update docs/STATE.md with current progress, metrics and open problems. Run at the end of every working session so the next session starts with accurate context.
---

# Update project state

Rewrite `docs/STATE.md` to reflect reality right now.

1. Read the current `docs/STATE.md`.
2. Read `docs/METRICS.md` if it exists, and run `fce stats` if the CLI works.
3. Rewrite `docs/STATE.md` keeping the existing structure:
   - **Completed** — phases whose gate genuinely passed. Do not mark a phase
     complete with acceptance criteria unchecked.
   - **Current numbers** — findings, issues, actions, sources, precision,
     recall, F1, asset counts. Real measured values only; write `—` for unknown.
   - **In progress** — the specific next task, not just the phase name.
   - **Open problems** — anything discovered and not yet fixed. Be specific
     enough that a future session can act on it without re-investigating.
   - **Decisions differing from CLAUDE.md** — and update `CLAUDE.md` too so the
     two never drift apart.

Report what changed in 3 lines. Do not pad the numbers or mark things done
optimistically — the whole value of this file is that it is trustworthy.
