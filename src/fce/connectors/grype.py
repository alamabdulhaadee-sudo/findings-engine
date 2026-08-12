"""Grype connector: container-image vulnerability JSON -> Finding + ScanOutcome.

Emits the same STRONG ``CONTAINER_IMAGE_DIGEST`` identity claim as Trivy (from
``source.target.repoDigests``) so the two scanners' findings resolve to one asset
in Phase 1. Grype has no EOSL concept, so its scans are SCANNED.
"""

import base64
import json
from typing import Any

from fce.connectors.base import (
    IngestContext,
    ScanResult,
    extract_image_digest,
    parse_timestamp,
)
from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    FixState,
    IdentityClaim,
    IdentityClaimKind,
    ProvenanceClaim,
    ProvenanceClaimKind,
    ScanOutcome,
    ScanStatus,
    compute_finding_id,
)
from fce.normalize.identifiers import extract_cves
from fce.normalize.packages import canonicalize_package
from fce.normalize.severity import normalize_severity

_FIX_STATE = {
    "fixed": FixState.FIXED,
    "not-fixed": FixState.NOT_FIXED,
    "wont-fix": FixState.WONT_FIX,
    "unknown": FixState.UNKNOWN,
}


def _cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    entries = vuln.get("cvss") or []
    fallback: tuple[float, str | None] | None = None
    for entry in entries:
        base_score = (entry.get("metrics") or {}).get("baseScore")
        if base_score is None:
            continue
        is_v3 = str(entry.get("version", "")).startswith("3")
        if is_v3 and entry.get("type") == "Primary":
            return float(base_score), entry.get("vector")
        if fallback is None:
            fallback = (float(base_score), entry.get("vector"))
    return fallback if fallback is not None else (None, None)


def _base_image_digest(target: dict[str, Any]) -> str | None:
    """Best-effort: read org.opencontainers.image.base.digest from the OCI manifest."""
    manifest_b64 = target.get("manifest")
    if not manifest_b64:
        return None
    try:
        manifest = json.loads(base64.b64decode(manifest_b64))
        digest = (manifest.get("annotations") or {}).get("org.opencontainers.image.base.digest")
    except (ValueError, TypeError):
        return None
    return str(digest).strip().lower() if digest else None


class GrypeConnector:
    source_name = "grype"

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult:
        source = payload.get("source") or {}
        target = source.get("target") or {}
        distro = payload.get("distro") or {}
        digest = extract_image_digest(target.get("repoDigests")) or context.image_digest
        scanned_at = parse_timestamp(
            (payload.get("descriptor") or {}).get("timestamp"), default=context.scanned_at
        )
        asset_ref = digest or context.target

        identity_claims: list[IdentityClaim] = []
        if digest:
            identity_claims.append(
                IdentityClaim(
                    kind=IdentityClaimKind.CONTAINER_IMAGE_DIGEST,
                    value=digest,
                    strength=ClaimStrength.STRONG,
                    observed_at=scanned_at,
                    source=self.source_name,
                )
            )
        provenance: list[ProvenanceClaim] = []
        base_digest = _base_image_digest(target)
        if base_digest:
            provenance.append(
                ProvenanceClaim(kind=ProvenanceClaimKind.BASE_IMAGE_DIGEST, value=base_digest)
            )

        findings: list[Finding] = []
        quarantined: list[tuple[dict[str, Any], str]] = []
        for match in payload.get("matches") or []:
            try:
                findings.append(
                    self._finding(match, asset_ref, identity_claims, provenance, scanned_at)
                )
            except (KeyError, ValueError, TypeError) as exc:
                quarantined.append((match, f"grype parse error: {exc}"))

        outcome = ScanOutcome(
            source=self.source_name,
            asset_ref=asset_ref,
            status=ScanStatus.SCANNED,  # Grype has no EOSL concept
            eosl=False,
            os_family=distro.get("name"),
            os_name=distro.get("version"),
            finding_count=len(findings),
            scanned_at=scanned_at,
            raw={"source": {"type": source.get("type")}, "distro": distro},
        )
        return ScanResult(findings=findings, outcome=outcome, quarantined=quarantined)

    def _finding(
        self,
        match: dict[str, Any],
        asset_ref: str,
        identity_claims: list[IdentityClaim],
        provenance: list[ProvenanceClaim],
        scanned_at: Any,
    ) -> Finding:
        if not identity_claims:
            raise ValueError("no container image digest; cannot identify asset")

        vuln = match["vulnerability"]
        artifact = match["artifact"]
        vuln_id = str(vuln["id"])
        pkg_name, ecosystem = canonicalize_package(str(artifact["name"]), artifact.get("type"))
        installed = artifact.get("version")

        cvss_score, cvss_vector = _cvss(vuln)
        severity_norm, severity_method = normalize_severity(vuln.get("severity"), cvss_score)
        fix = vuln.get("fix") or {}
        fixed_versions = [str(v) for v in fix.get("versions") or []]
        fix_state = _FIX_STATE.get(
            str(fix.get("state", "")), FixState.FIXED if fixed_versions else FixState.UNKNOWN
        )
        cwes = list(
            dict.fromkeys(str(c["cwe"]).upper() for c in vuln.get("cwes") or [] if c.get("cwe"))
        )

        native_id = "|".join(
            [asset_ref, vuln_id, str(artifact.get("id", "")), pkg_name, str(installed or "")]
        )
        return Finding(
            finding_id=compute_finding_id(self.source_name, native_id),
            source=self.source_name,
            source_native_id=native_id,
            ocsf_class_uid=2002,
            finding_type=FindingType.VULNERABILITY,
            title=str(vuln.get("description") or vuln_id)[:120],
            description=vuln.get("description"),
            severity_native=vuln.get("severity"),
            severity_normalized=severity_norm,
            severity_method=severity_method,
            vuln_id=vuln_id,
            cve_ids=extract_cves(vuln_id),
            cwe_ids=cwes,
            cvss_vector=cvss_vector,
            package_name=pkg_name,
            package_ecosystem=ecosystem,
            installed_version=installed,
            fixed_versions=fixed_versions,
            fix_state=fix_state,
            identity_claims=identity_claims,
            provenance_claims=provenance,
            first_seen=scanned_at,
            last_seen=scanned_at,
            raw=match,
        )
