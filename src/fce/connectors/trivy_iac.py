"""Trivy-IaC connector: ``trivy config`` misconfiguration JSON -> Finding (Phase 3).

The IaC-posture counterpart to tfsec (see that module for the corroboration logic).
Trivy reports the **bare** AVD id (``AWS-0028``); ``normalize.controls`` reconciles
it with tfsec's ``AVD-AWS-0028`` form onto one ``control_id``. Trivy's ``Target`` is
already repo-relative, so unlike tfsec it depends on the ``repo_url`` hint to know
which asset it scanned — without it, tfsec and Trivy-IaC would not resolve to one
TerraGoat asset and could not corroborate.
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


class TrivyIacConnector:
    source_name = "trivy-iac"

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult:
        scanned_at = context.scanned_at
        controls = default_controls_map()
        findings: list[Finding] = []
        quarantined: list[tuple[dict[str, Any], str]] = []
        repo_seen: str | None = None

        for result in payload.get("Results") or []:
            target = result.get("Target")
            for misconfig in result.get("Misconfigurations") or []:
                if misconfig.get("Status") != "FAIL":
                    continue  # PASS/EXCEPTION rows are not findings
                try:
                    finding, repo = self._finding(misconfig, target, context, scanned_at, controls)
                except (KeyError, ValueError, TypeError) as exc:
                    quarantined.append((misconfig, f"trivy-iac parse error: {exc}"))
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
            raw={"tool": "trivy-iac", "target": context.target},
        )
        return ScanResult(findings=findings, outcome=outcome, quarantined=quarantined)

    def _finding(
        self,
        misconfig: dict[str, Any],
        target: str | None,
        context: IngestContext,
        scanned_at: datetime,
        controls: Any,
    ) -> tuple[Finding, str]:
        cause = misconfig.get("CauseMetadata") or {}
        repo, file_path = split_repo_path(target, repo_url=context.repo_url)
        repo_id = (context.repo_url or repo or context.target).strip().lower()

        rule_id = misconfig.get("ID") or misconfig.get("AVDID")
        control_id = controls.canonical(self.source_name, rule_id)
        resource = cause.get("Resource")
        severity_norm, severity_method = normalize_severity(misconfig.get("Severity"), None)

        # Message discriminates distinct sub-findings sharing rule+resource+line
        # (e.g. AWS-0038 per EKS log type; GCP-0054 COS-image vs node-pool) — see the
        # tfsec note. Tier 2 still folds them into one issue on the fingerprint.
        native_id = "|".join(
            [
                repo_id,
                file_path,
                str(rule_id or ""),
                str(resource or ""),
                str(cause.get("StartLine") or ""),
                str(misconfig.get("Message") or ""),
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
                title=str(misconfig.get("Title") or rule_id or "trivy-iac finding")[:200],
                description=misconfig.get("Description") or misconfig.get("Message"),
                severity_native=misconfig.get("Severity"),
                severity_normalized=severity_norm,
                severity_method=severity_method,
                rule_id=rule_id,
                rule_family=cause.get("Service"),
                control_id=control_id,
                resource=resource,
                repo=repo_slug(repo_id) or repo_id,
                file_path=file_path or None,
                line_start=cause.get("StartLine"),
                line_end=cause.get("EndLine"),
                identity_claims=[claim],
                provenance_claims=provenance,
                first_seen=scanned_at,
                last_seen=scanned_at,
                raw=misconfig,
            ),
            repo_id,
        )
