"""Tier 2 — deterministic fingerprints, one function per finding type.

A single universal fingerprint is the most common design mistake in this space:
finding types have genuinely different identity semantics. The dispatch below
keeps them apart. Findings that lack the fields their fingerprint needs return
``None`` and are routed to a counted ``unfingerprintable`` bucket by the caller —
never silently dropped (that count is a real quality metric).

Design notes worth defending:
- **Vulnerability excludes version.** Trivy says ``1.1.1f-1ubuntu2.19``, Grype
  ``1.1.1f``; including version guarantees a missed merge. The key is
  ``(asset, vuln_id, ecosystem, package)`` — reuses ``normalize.vuln_fingerprint``.
- **SAST/secret are repo-scoped** and key on ``snippet_hash`` (the bracket-balanced
  logical statement, not the line number), so a finding survives edits above it.
- **Misconfigurations key on ``(asset, control_id, file, resource)``** — control
  alone over-collapses distinct resources failing one check.
- **Detections are time-bucketed** so one alert firing 60x in an hour is one issue.

Phase 3 exercises VULNERABILITY, SAST and MISCONFIGURATION on real data; DETECTION
and SECRET are specified here so the shape is correct when their connectors arrive.
"""

from __future__ import annotations

from hashlib import sha256

from fce.models import Finding, FindingType
from fce.normalize.fingerprint import vuln_fingerprint


def _sha(*parts: object) -> str:
    return sha256("|".join(str(p or "") for p in parts).encode("utf-8")).hexdigest()


def fingerprint(f: Finding, asset_id: str) -> str | None:
    """Return the Tier 2 fingerprint for a finding, or ``None`` if unkeyable."""
    match f.finding_type:
        case FindingType.VULNERABILITY:
            if not (f.vuln_id and f.package_name and f.package_ecosystem):
                return None
            # already-canonical ecosystem/package from Phase 0 normalization
            return "vuln:" + vuln_fingerprint(
                asset_id, f.vuln_id, f.package_ecosystem, f.package_name
            )
        case FindingType.MISCONFIGURATION:
            if not f.control_id:
                return None
            # Key includes file + resource, NOT control alone: two distinct security
            # groups failing one check (same control_id) are two problems with two
            # fixes, not one. Keying on (asset, control) collapsed ~20 real terragoat
            # resources into one issue — a false merge (P5). control_id is already a
            # cross-tool canonical (curated key or AVD id), so tfsec and trivy-iac
            # still converge on the SAME (control, file, resource) and corroborate.
            return "misc:" + _sha(asset_id, f.control_id, f.file_path, f.resource)
        case FindingType.SAST:
            if not (f.repo and f.file_path and f.snippet_hash):
                return None
            cwe = f.cwe_ids[0] if f.cwe_ids else ""
            return "sast:" + _sha(f.repo, f.file_path, cwe, f.snippet_hash)
        case FindingType.DETECTION:
            if not (f.mitre_techniques or f.rule_id):
                return None
            technique = f.mitre_techniques[0] if f.mitre_techniques else ""
            bucket = f.first_seen.replace(minute=0, second=0, microsecond=0).isoformat()
            return "det:" + _sha(asset_id, technique, f.rule_family, bucket)
        case FindingType.SECRET:
            if not (f.repo and f.file_path and f.rule_id and f.snippet_hash):
                return None
            return "secret:" + _sha(f.repo, f.file_path, f.rule_id, f.snippet_hash[:16])
    return None
