"""Identity and provenance claims (MASTER-CONTEXT §5, verbatim)."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from fce.models.enums import ClaimStrength, IdentityClaimKind, ProvenanceClaimKind


class IdentityClaim(BaseModel):
    """A claim that a finding concerns a particular asset.

    STRONG claims (image digest, ARN, instance id) are globally unique and safe
    to merge assets on alone. WEAK claims (hostname, IP, short name) need
    corroboration. This distinction is what Phase 1's resolver is built on.
    """

    model_config = ConfigDict(extra="forbid")

    kind: IdentityClaimKind
    value: str  # normalized by the connector: lowercased, stripped
    strength: ClaimStrength
    observed_at: datetime
    source: str


class ProvenanceClaim(BaseModel):
    """A claim about where an asset/finding came from (base image, IaC module).

    Feeds Phase 5 root-cause correlation, not asset identity.
    """

    model_config = ConfigDict(extra="forbid")

    kind: ProvenanceClaimKind
    value: str
