# Workflow — Claude Code vs. web chat

## Is using Claude Code a good idea here?

Yes, for most of it. Three concrete reasons:

1. **`CLAUDE.md` loads automatically.** You stop pasting the master context into
   every chat. That was the main overhead in the web-chat plan and it disappears.
2. **It reads and writes your actual files.** No copying code out of a chat
   window, no drift between what you discussed and what's on disk.
3. **It can run things.** `pytest`, `ruff`, `fce evaluate` — it sees real output
   and real failures instead of guessing.

**The honest caveat:** Claude Code is not cheaper per unit of work. It reads
files, runs commands, and iterates, which consumes usage. What it buys you is
*less wasted* work — no re-explaining, no transcription errors, no
"actually that function doesn't exist." Efficiency comes from tighter loops, not
from a lower rate. Both Claude Code and the web app draw on the same plan usage.

The second caveat is subtler and matters more: **Claude Code is very good at
producing code quickly, which makes it easy to accumulate a large codebase you
don't fully understand.** For a portfolio project whose entire purpose is
demonstrating that *you* can build this, that's a real risk. An interviewer will
ask why you excluded version from the vulnerability fingerprint. Mitigations are
built into the phase skills — they force plan mode on anything algorithmic and
make you approve the approach before code gets written. Use that. If you find
yourself accepting a plan you can't explain back, stop and ask for the reasoning
instead of the code.

---

## The split

### Claude Code — Phases 0 through 7

All the building. Each phase has a skill: `/phase-0` … `/phase-7`.

Also useful there:

| Command | Use |
|---|---|
| `/update-state` | End of every session. Rewrites `docs/STATE.md`. |
| `/check-metrics` | After any change to resolution, dedup, correlation or scoring. |
| `/new-connector checkov` | Scaffold a connector following the project protocol. |

### Claude web chat — better for these

**Phase 8 (portfolio and launch).** Long-form writing, iterating on framing,
tone, and what goes above the fold. Chat is a better medium for that than a
terminal, and you want to argue with the drafts.

**Design debates before you commit.** "Should corroboration be a confidence
factor or a severity factor?" — that's a conversation, not a coding task. Have
it in chat, decide, then bring the decision into Claude Code as a one-line
instruction.

**Interpreting the manual diff exercise.** Paste two scanner JSON snippets and
talk through what differs. Faster than having a coding agent explain it.

**Interview prep.** Rehearsing the 3-minute walkthrough, pressure-testing your
answers, working out what you'd say to "would this hold up in production?"

**When you're stuck conceptually rather than mechanically.** If the question is
"what should this algorithm do," chat first. If it's "implement this algorithm,"
Claude Code.

---

## Session pattern in Claude Code

```
$ cd findings-engine
$ claude

> /phase-1
```

The skill will read `docs/STATE.md` and the phase brief, confirm the starting
point, and enter plan mode on the hard part. Review the plan properly — that
review is where you learn the design well enough to defend it.

At the end:

```
> /update-state
```

Then commit. One commit per meaningful unit, with a message explaining *why*,
not what. Your commit history is a visible artifact on a portfolio project.

---

## Rules worth keeping

**Read `docs/STATE.md` yourself occasionally.** If it's drifted from reality,
the next session starts from a wrong premise.

**Don't let a phase run long.** If you're three hours in and the gate isn't
close, `/update-state`, commit, and start fresh. Long sessions accumulate context
that makes the model less precise, not more.

**Approve plans, don't rubber-stamp them.** If you can't explain the approach
back in two sentences, ask for the reasoning before the code.

**Re-run `/check-metrics` after every logic change.** Regressions are much easier
to find one change later than ten.

**Never let it raise a threshold to fix a precision drop.** That's in `CLAUDE.md`
as a standing instruction, but watch for it anyway — it's the most tempting wrong
fix in the whole project.

---

## If you've never used Claude Code

```bash
npm install -g @anthropic-ai/claude-code
cd findings-engine
claude
```

It'll prompt you to authenticate on first run. Type `/help` to see built-in
commands, or `/` to browse — your phase skills appear in that list too.

Useful built-ins: `/memory` (view and edit what's loaded from `CLAUDE.md`),
`/clear` (reset context between phases), `/model` (switch models), and plan mode
(shift+tab twice) for anything you want proposed before it's written.

Docs: https://docs.claude.com/en/docs/claude-code/overview
