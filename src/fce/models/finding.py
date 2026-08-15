"""The canonical normalized finding record (MASTER-CONTEXT §5 + Phase 0 additions)."""

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fce.models.claims import IdentityClaim, ProvenanceClaim
from fce.models.enums import FindingType, FixState, SeverityMethod

# uuid5 over a fixed namespace makes finding_id a pure function of
# (source, source_native_id) -> re-ingesting the same scan is idempotent.
_FINDING_NAMESPACE = uuid.NAMESPACE_URL


def compute_finding_id(source: str, source_native_id: str) -> str:
    """Stable, idempotent finding id. Re-ingesting the same scan produces no new rows."""
    return str(uuid.uuid5(_FINDING_NAMESPACE, f"{source}:{source_native_id}"))


class Finding(BaseModel):
    """One normalized finding from one source about one asset.

    Severity is PER SOURCE and is never collapsed across sources: there is one
    Finding per (source, cve, package), each keeping its own severity_native and
    severity_normalized. ``severity_method`` records how the score was derived so
    issue-level aggregation (Phase 6) can prefer a source that measured severity
    over one where it was imputed. Concretely, a CVE rated HIGH by Trivy and
    UNKNOWN by Grype yields a Trivy finding at 75/native_map and a Grype finding
    at 50/imputed_default; the merged issue resolves to 75, not a diluted 50.
    """

    model_config = ConfigDict(extra="forbid")

    finding_id: str  # compute_finding_id(source, source_native_id)
    source: str  # "trivy" | "grype" | ...
    source_native_id: str
    ocsf_class_uid: int
    finding_type: FindingType

    title: str
    description: str | None = None

    severity_native: str | None = None  # retained verbatim per source; never discarded
    severity_normalized: int = Field(ge=0, le=100)
    severity_method: SeverityMethod

    # The scanner's primary vulnerability identifier, verbatim: usually a CVE, but
    # also GHSA/DLA/TEMP advisories (Trivy reports DLA-*/TEMP-*, Grype GHSA-*). This
    # is the value the Tier 2 fingerprint keys on (a GHSA-only finding fingerprints
    # on its GHSA id), and what "distinct vulnerabilities" is counted over.
    vuln_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_vector: str | None = None

    package_name: str | None = None  # canonicalized via normalize.packages
    package_ecosystem: str | None = None  # pypi|npm|deb|rpm|maven|go
    installed_version: str | None = None
    # Trivy emits a string, Grype an array -> normalized to a list. An empty list
    # with fix_state=NOT_FIXED (no fix exists) is distinct from fix_state=UNKNOWN.
    fixed_versions: list[str] = Field(default_factory=list)
    fix_state: FixState | None = None

    repo: str | None = None
    file_path: str | None = None  # normalized, repo-relative
    line_start: int | None = None
    line_end: int | None = None
    snippet_hash: str | None = None  # whitespace/identifier-normalized

    rule_id: str | None = None
    rule_family: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    control_id: str | None = None  # canonicalized via controls_map.yaml (Phase 3)
    # Phase 3: the misconfigured resource address (e.g. Terraform "aws_security_group.
    # default"). Part of the misconfiguration fingerprint alongside control_id +
    # file_path — keying on control_id alone collapses distinct resources that fail
    # the same check into one issue (a false merge; P5).
    resource: str | None = None

    identity_claims: list[IdentityClaim] = Field(default_factory=list)
    provenance_claims: list[ProvenanceClaim] = Field(default_factory=list)

    first_seen: datetime
    last_seen: datetime
    raw: dict[str, Any]  # original payload, ALWAYS retained (needed to debug dedup)

    @model_validator(mode="after")
    def _require_identity_claim(self) -> Self:
        # Invariant: every finding carries >=1 IdentityClaim, or asset resolution
        # (Phase 1) has nothing to work with.
        if not self.identity_claims:
            raise ValueError("Finding must carry at least one IdentityClaim")
        return self
