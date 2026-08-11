"""Trivy connector: container-image vulnerability JSON -> Finding + ScanOutcome.

Key Phase-0 behaviours (docs/normalization-notes.md):
- Emit a STRONG ``CONTAINER_IMAGE_DIGEST`` identity claim from ``Metadata.RepoDigests``
  so this scan is provably about the same asset Grype saw.
- Capture ``Metadata.OS.EOSL``. On an EOSL distro Trivy silently returns 0 findings,
  so the ScanOutcome is PARTIAL with ``coverage_trustworthy=False`` — never SCANNED.
"""

from typing import Any

from fce.connectors.base import (
    IngestContext,
    ScanResult,
    ecosystem_from_purl,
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

_STATUS_FIX = {
    "will_not_fix": FixState.WONT_FIX,
    "end_of_life": FixState.WONT_FIX,
    "affected": FixState.NOT_FIXED,
    "fix_deferred": FixState.NOT_FIXED,
}


def _cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    cvss = vuln.get("CVSS") or {}
    ordered = [cvss[s] for s in ("nvd", "redhat", "ghsa") if s in cvss]
    ordered += [v for k, v in cvss.items() if k not in ("nvd", "redhat", "ghsa")]
    for entry in ordered:
        score = entry.get("V3Score") or entry.get("V2Score")
        if score is not None:
            return float(score), entry.get("V3Vector") or entry.get("V2Vector")
    return None, None


def _fix(vuln: dict[str, Any]) -> tuple[list[str], FixState]:
    fixed = vuln.get("FixedVersion")
    if fixed:
        return [v.strip() for v in str(fixed).split(",") if v.strip()], FixState.FIXED
    return [], _STATUS_FIX.get(str(vuln.get("Status", "")), FixState.UNKNOWN)


class TrivyConnector:
    source_name = "trivy"

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult:
        metadata = payload.get("Metadata") or {}
        os_info = metadata.get("OS") or {}
        eosl = bool(os_info.get("EOSL", False))
        digest = extract_image_digest(metadata.get("RepoDigests")) or context.image_digest
        scanned_at = parse_timestamp(payload.get("CreatedAt"), default=context.scanned_at)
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

        findings: list[Finding] = []
        quarantined: list[tuple[dict[str, Any], str]] = []
        for result in payload.get("Results") or []:
            result_type = result.get("Type")
            for vuln in result.get("Vulnerabilities") or []:
                try:
                    findings.append(
                        self._finding(vuln, result_type, asset_ref, identity_claims, scanned_at)
                    )
                except (KeyError, ValueError, TypeError) as exc:
                    quarantined.append((vuln, f"trivy parse error: {exc}"))

        outcome = ScanOutcome(
            source=self.source_name,
            asset_ref=asset_ref,
            status=ScanStatus.PARTIAL if eosl else ScanStatus.SCANNED,
            eosl=eosl,
            os_family=os_info.get("Family"),
            os_name=os_info.get("Name"),
            reason=(f"{os_info.get('Family')} {os_info.get('Name')} EOSL" if eosl else None),
            finding_count=len(findings),
            scanned_at=scanned_at,
            raw={"Metadata": metadata},
        )
        return ScanResult(findings=findings, outcome=outcome, quarantined=quarantined)

    def _finding(
        self,
        vuln: dict[str, Any],
        result_type: str | None,
        asset_ref: str,
        identity_claims: list[IdentityClaim],
        scanned_at: Any,
    ) -> Finding:
        if not identity_claims:
            raise ValueError("no container image digest; cannot identify asset")

        vuln_id = str(vuln["VulnerabilityID"])
        purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
        eco_raw = ecosystem_from_purl(purl) or result_type
        pkg_name, ecosystem = canonicalize_package(str(vuln["PkgName"]), eco_raw)
        installed = vuln.get("InstalledVersion")
        pkg_path = vuln.get("PkgPath") or ""

        cvss_score, cvss_vector = _cvss(vuln)
        severity_norm, severity_method = normalize_severity(vuln.get("Severity"), cvss_score)
        fixed_versions, fix_state = _fix(vuln)

        native_id = "|".join(
            [asset_ref, vuln_id, ecosystem, pkg_name, str(installed or ""), pkg_path]
        )
        provenance: list[ProvenanceClaim] = []
        if pkg_path:  # lang-pkg manifest path — a Phase 5 root-cause grouping signal
            provenance.append(
                ProvenanceClaim(kind=ProvenanceClaimKind.PACKAGE_MANIFEST, value=pkg_path)
            )

        return Finding(
            finding_id=compute_finding_id(self.source_name, native_id),
            source=self.source_name,
            source_native_id=native_id,
            ocsf_class_uid=2002,
            finding_type=FindingType.VULNERABILITY,
            title=str(vuln.get("Title") or vuln_id),
            description=vuln.get("Description"),
            severity_native=vuln.get("Severity"),
            severity_normalized=severity_norm,
            severity_method=severity_method,
            vuln_id=vuln_id,
            cve_ids=extract_cves(vuln_id),
            cwe_ids=[str(c).upper() for c in vuln.get("CweIDs") or []],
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
            raw=vuln,
        )
