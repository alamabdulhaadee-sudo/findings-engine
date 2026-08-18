"""tfsec connector: Terraform misconfiguration JSON -> Finding + ScanOutcome (Phase 3).

tfsec and Trivy-IaC are both Aqua tools scanning the same TerraGoat checkout in
different vocabularies. They corroborate because both resolve to one canonical
``control_id`` (AVD reconciliation, ``normalize.controls``) and one repo asset (the
``repo_url`` hint), and the misconfiguration fingerprint keys on
``(asset, control_id, file, resource)`` — file + resource included so ~20 distinct
security groups failing one check stay distinct (P5), while the *same* resource
failing the *same* check under two tools collapses to one issue.

tfsec reports an **absolute** ``location.filename``; ``split_repo_path`` reduces it
to the repo-relative form Trivy-IaC already uses, so both key on the same path.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fce.connectors.base import IngestContext, ScanResult, repo_slug, split_repo_path
from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    IdentityClaim,
    IdentityClaimKind,
    ProvenanceClaim,
    ProvenanceClaimKind,
    ScanOutcome,
    ScanStatus,
    compute_finding_id,
)
from fce.normalize.controls import default_controls_map
from fce.normalize.severity import normalize_severity

_PASSED_STATUS = 1  # tfsec: 0 = failed (a finding), 1 = passed, 2 = ignored


class TfsecConnector:
    source_name = "tfsec"

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult:
        scanned_at = context.scanned_at
        controls = default_controls_map()
        findings: list[Finding] = []
        quarantined: list[tuple[dict[str, Any], str]] = []
        repo_seen: str | None = None

        for result in payload.get("results") or []:
            if result.get("status") == _PASSED_STATUS:
                continue  # passed checks are not findings
            try:
                finding, repo = self._finding(result, context, scanned_at, controls)
            except (KeyError, ValueError, TypeError) as exc:
                quarantined.append((result, f"tfsec parse error: {exc}"))
                continue
            findings.append(finding)
            repo_seen = repo_seen or repo

        outcome = ScanOutcome(
            source=self.source_name,
            asset_ref=repo_seen or context.target,
            status=ScanStatus.SCANNED,
            eosl=False,
            os_family=None,
            os_name=None,
            reason=None,
            finding_count=len(findings),
            scanned_at=scanned_at,
            raw={"tool": "tfsec", "target": context.target},
        )
        return ScanResult(findings=findings, outcome=outcome, quarantined=quarantined)

    def _finding(
        self, result: dict[str, Any], context: IngestContext, scanned_at: datetime, controls: Any
    ) -> tuple[Finding, str]:
        location = result.get("location") or {}
        repo, file_path = split_repo_path(location.get("filename"), repo_url=context.repo_url)
        repo_id = (context.repo_url or repo or context.target).strip().lower()

        rule_id = result.get("rule_id")
        control_id = controls.canonical(self.source_name, rule_id)
        resource = result.get("resource")
        severity_norm, severity_method = normalize_severity(result.get("severity"), None)

        # description discriminates distinct sub-findings that share rule+resource+
        # line (e.g. AVD-AWS-0038 fires once per EKS control-plane log type); without
        # it the second collides on finding_id and is quarantined as a false dup.
        # Tier 2 (asset, control, file, resource) still folds them into one issue.
        native_id = "|".join(
            [
                repo_id,
                file_path,
                str(rule_id or ""),
                str(resource or ""),
                str(location.get("start_line") or ""),
                str(result.get("description") or ""),
            ]
        )
        claim = IdentityClaim(
            kind=IdentityClaimKind.REPO_URL,
            value=repo_id,
            strength=ClaimStrength.STRONG,
            observed_at=scanned_at,
            source=self.source_name,
        )
        provenance: list[ProvenanceClaim] = []
        module = file_path.rsplit("/", 1)[0] if "/" in file_path else file_path
        if module:
            provenance.append(ProvenanceClaim(kind=ProvenanceClaimKind.IAC_MODULE, value=module))

        return (
            Finding(
                finding_id=compute_finding_id(self.source_name, native_id),
                source=self.source_name,
                source_native_id=native_id,
                ocsf_class_uid=2003,
                finding_type=FindingType.MISCONFIGURATION,
                title=str(result.get("rule_description") or rule_id or "tfsec finding")[:200],
                description=result.get("description"),
                severity_native=result.get("severity"),
                severity_normalized=severity_norm,
                severity_method=severity_method,
                rule_id=rule_id,
                rule_family=result.get("rule_service"),
                control_id=control_id,
                resource=resource,
                repo=repo_slug(repo_id) or repo_id,
                file_path=file_path or None,
                line_start=location.get("start_line"),
                line_end=location.get("end_line"),
                identity_claims=[claim],
                provenance_claims=provenance,
                first_seen=scanned_at,
                last_seen=scanned_at,
                raw=result,
            ),
            repo_id,
        )
