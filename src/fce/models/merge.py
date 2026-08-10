"""MergeDecision — the audit record for every merge (MASTER-CONTEXT §5, verbatim).

Explainable by construction (P3): every merge writes one of these with evidence.
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class MergeDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    tier: Literal["exact", "fingerprint", "semantic", "manual"]
    left_id: str
    right_id: str
    merged: bool
    confidence: float
    evidence: dict[str, Any]  # matched fields, similarity scores, block key
    decided_at: datetime
