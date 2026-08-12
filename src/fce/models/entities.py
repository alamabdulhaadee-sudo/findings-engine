"""Downstream entities: Asset, Issue, RemediationAction (MASTER-CONTEXT §5, verbatim)."""

from pydantic import BaseModel, ConfigDict, Field

from fce.models.claims import IdentityClaim
from fce.models.enums import FindingType
from fce.models.merge import MergeDecision


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str  # stable hash of strongest identity claim
    primary_identifier: str
    asset_type: str  # host|container|repo|cloud_resource|identity
    identity_claims: list[IdentityClaim]
    environment: str | None = None  # prod|staging|dev
    criticality: int | None = None  # 1-5
    internet_facing: bool | None = None
    data_classification: str | None = None
    merge_provenance: list[MergeDecision] = Field(default_factory=list)


class Issue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issue_id: str
    fingerprint: str
    asset_id: str
    finding_type: FindingType
    canonical_title: str
    member_finding_ids: list[str]
    contributing_sources: list[str]
    corroboration_count: int  # distinct sources agreeing
    merge_decisions: list[MergeDecision] = Field(default_factory=list)


class RemediationAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    root_cause_kind: str  # base_image|iac_module|lockfile|iam_policy|single
    root_cause_value: str
    fix_description: str
    resolved_issue_ids: list[str]
    affected_asset_ids: list[str]
    score: float = Field(ge=0, le=100)
    factor_contributions: dict[str, float]  # must sum to score (validated in Phase 6)
    explanation: str  # plain-language "why this rank"
