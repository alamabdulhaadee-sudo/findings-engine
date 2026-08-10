#!/usr/bin/env bash
# Clone deliberately vulnerable applications to scan.
# These produce REAL findings with genuine cross-tool overlap.
set -euo pipefail
mkdir -p targets && cd targets

clone () {
  local url="$1" dir="$2"
  if [ -d "$dir" ]; then echo "  skip  $dir (exists)"
  else echo "  clone $dir"; git clone --depth 1 "$url" "$dir" >/dev/null 2>&1; fi
}

echo "==> SAST targets (Semgrep + Bandit overlap)"
clone https://github.com/juice-shop/juice-shop juice-shop
clone https://github.com/OWASP/NodeGoat NodeGoat
clone https://github.com/we45/Vulnerable-Flask-App vulnerable-flask-app

echo "==> IaC targets (Checkov + tfsec + Trivy overlap)"
clone https://github.com/bridgecrewio/terragoat terragoat
clone https://github.com/bridgecrewio/cfngoat cfngoat

echo "==> Done. Now run: bash scripts/run_scans.sh"
