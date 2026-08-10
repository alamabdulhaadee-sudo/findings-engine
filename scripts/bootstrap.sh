#!/usr/bin/env bash
# One-time setup. Run from the repo root: bash scripts/bootstrap.sh
set -euo pipefail

echo "==> Checking prerequisites"
command -v uv     >/dev/null || { echo "MISSING uv     — curl -LsSf https://astral.sh/uv/install.sh | sh"; exit 1; }
command -v docker >/dev/null || echo "WARNING: docker not found (needed for container scans)"
command -v trivy  >/dev/null || echo "WARNING: trivy not found  — brew install trivy"
command -v grype  >/dev/null || echo "WARNING: grype not found  — see anchore/grype install script"

echo "==> Creating environment"
uv venv
uv sync --extra dev

echo "==> Preparing directories"
mkdir -p data/raw/{trivy,grype,semgrep,bandit,checkov,tfsec,securityhub,splunk,sentinel}
mkdir -p data/{intel,synthetic,fixtures} targets

[ -f .env ] || { cp .env.example .env; echo "    created .env from template"; }

cat <<'MSG'

==> Done.

Next:
  source .venv/bin/activate
  bash scripts/fetch_targets.sh     # clone vulnerable apps
  bash scripts/run_scans.sh         # generate real findings
  claude                            # start Claude Code, then run /phase-0

MSG
