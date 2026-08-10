# Getting started

## 1. Prerequisites

```bash
# uv (Python env manager)
curl -LsSf https://astral.sh/uv/install.sh | sh

# Claude Code
npm install -g @anthropic-ai/claude-code

# Scanners
brew install trivy                     # or: apt install trivy
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Docker Desktop or Docker Engine — needed for container scans
```

On Windows use WSL2. Trivy, Grype and the shell scripts assume a Unix shell.

## 2. Set up

```bash
cd findings-engine
bash scripts/bootstrap.sh
source .venv/bin/activate
```

## 3. Get real data before writing any code

```bash
bash scripts/fetch_targets.sh   # clone vulnerable apps
bash scripts/run_scans.sh       # Trivy + Grype on shared-base images
```

## 4. Do the manual diff exercise (30 minutes — do not skip)

Open `data/raw/trivy/python_3.8-slim.json` and
`data/raw/grype/python_3.8-slim.json` side by side. Find five CVEs present in
both. Write down exactly how they differ:

- field path to the CVE ID
- field path to the package name — and whether the names match exactly
- version string format
- severity vocabulary, and whether they agree
- what identifies the **asset** in each

This is your normalization spec, discovered empirically instead of guessed. It's
the highest-value thirty minutes in the whole project, and it makes every
subsequent Claude Code session sharper because you'll know when an answer is
wrong.

## 5. Start building

```bash
claude
```

then:

```
> /phase-0
```

At the end of the session:

```
> /update-state
```

## 6. Read these

- `docs/WORKFLOW.md` — what to do in Claude Code vs. web chat
- `docs/plans/README-HOW-TO-USE.md` — the phase system
- `CLAUDE.md` — project memory, auto-loaded every session

## Where things live

| Path | What |
|---|---|
| `CLAUDE.md` | Auto-loaded project memory |
| `.claude/skills/` | `/phase-0` … `/phase-8`, `/update-state`, `/check-metrics`, `/new-connector` |
| `docs/plans/` | Full phase specs — the authoritative reference |
| `docs/STATE.md` | Progress and measured numbers |
| `config/` | Scoring weights, thresholds, control map, package aliases |
| `scripts/` | Bootstrap, target fetch, scan runner, rule extractor |
| `src/fce/` | The code you're about to write |
