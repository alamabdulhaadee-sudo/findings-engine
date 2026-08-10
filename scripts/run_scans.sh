#!/usr/bin/env bash
# Generate real scanner output. Safe to re-run — ingestion is idempotent.
set -euo pipefail

OUT=data/raw
mkdir -p $OUT/{trivy,grype,semgrep,bandit,checkov,tfsec,trivy-iac}

# Images chosen to SHARE base layers — that gives Phase 5 a real root-cause cluster.
IMAGES=("python:3.8-slim" "python:3.9-slim" "node:14" "ubuntu:18.04")

echo "==> Container scans (Trivy + Grype: same images, two opinions)"
for img in "${IMAGES[@]}"; do
  safe=$(echo "$img" | tr ':/' '__')
  if command -v trivy >/dev/null; then
    echo "  trivy  $img"
    trivy image --quiet --format json -o "$OUT/trivy/${safe}.json" "$img" || echo "    failed"
  fi
  if command -v grype >/dev/null; then
    echo "  grype  $img"
    grype "$img" -o json > "$OUT/grype/${safe}.json" 2>/dev/null || echo "    failed"
  fi
done

echo "==> SAST scans (Phase 3)"
if command -v semgrep >/dev/null && [ -d targets/juice-shop ]; then
  semgrep --config auto --sarif -o "$OUT/semgrep/juice-shop.sarif" targets/juice-shop 2>/dev/null || true
fi
if command -v bandit >/dev/null && [ -d targets/vulnerable-flask-app ]; then
  bandit -r targets/vulnerable-flask-app -f json -o "$OUT/bandit/vfa.json" 2>/dev/null || true
fi

echo "==> IaC scans (Phase 3)"
if [ -d targets/terragoat ]; then
  command -v checkov >/dev/null && checkov -d targets/terragoat -o json --quiet > "$OUT/checkov/terragoat.json" 2>/dev/null || true
  command -v tfsec   >/dev/null && tfsec targets/terragoat --format json > "$OUT/tfsec/terragoat.json" 2>/dev/null || true
  command -v trivy   >/dev/null && trivy config --quiet --format json -o "$OUT/trivy-iac/terragoat.json" targets/terragoat 2>/dev/null || true
fi

echo
echo "==> Output summary"
for d in "$OUT"/*/; do
  n=$(find "$d" -type f -name '*.json' -o -name '*.sarif' 2>/dev/null | wc -l | tr -d ' ')
  [ "$n" != "0" ] && printf "  %-14s %s files\n" "$(basename "$d")" "$n"
done

cat <<'MSG'

==> Next: the manual diff exercise (30 min, highest-value task in Phase 0)

Open one Trivy file and one Grype file for the SAME image side by side.
Find five CVEs present in both, and write down exactly how they differ:
  - field path to the CVE ID
  - field path to the package name, and whether the names match exactly
  - version string format
  - severity vocabulary, and whether they agree
  - what identifies the ASSET in each

That is your normalization spec, discovered rather than guessed.
MSG
