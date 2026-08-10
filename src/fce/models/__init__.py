"""Canonical data model (MASTER-CONTEXT §5, with Phase 0 additions).

Phase 0 additions over §5, justified in docs/normalization-notes.md:
- ``SeverityMethod`` + ``Finding.severity_method`` — imputed vs measured severity
- ``FixState`` + ``Finding.fixed_versions`` / ``fix_state`` — list, not scalar
- ``ScanStatus`` + ``ScanOutcome`` — scanned/partial/skipped coverage tracking
"""

from fce.models.claims import IdentityClaim, ProvenanceClaim
from fce.models.entities import Asset, Issue, RemediationAction
from fce.models.enums import (
    ClaimStrength,
    FindingType,
    FixState,
    IdentityClaimKind,
    ProvenanceClaimKind,
    ScanStatus,
    SeverityMethod,
)
from fce.models.finding import Finding, compute_finding_id
from fce.models.merge import MergeDecision
from fce.models.scan import ScanOutcome

__all__ = [
    "Asset",
    "ClaimStrength",
    "Finding",
    "FindingType",
    "FixState",
    "IdentityClaim",
    "IdentityClaimKind",
    "Issue",
    "MergeDecision",
    "ProvenanceClaim",
    "ProvenanceClaimKind",
    "RemediationAction",
    "ScanOutcome",
    "ScanStatus",
    "SeverityMethod",
    "compute_finding_id",
]
