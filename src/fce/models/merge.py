"""MergeDecision — the audit record for every merge (MASTER-CONTEXT §5, verbatim).

Explainable by construction (P3): every merge writes one of these with evidence.
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class MergeDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    # "identity" = asset entity resolution (Phase 1); the others are finding->issue
    # dedup tiers. "identity" extends MASTER-CONTEXT §5's dedup-only list because the
    # resolver emits the same audit record for asset merges (and refusals); recorded
    # as a deviation in docs/STATE.md and CLAUDE.md.
    tier: Literal["identity", "exact", "fingerprint", "semantic", "manual"]
    left_id: str
    right_id: str
    merged: bool
    confidence: float
    evidence: dict[str, Any]  # matched fields, similarity scores, block key
    decided_at: datetime
