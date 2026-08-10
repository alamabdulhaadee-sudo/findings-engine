"""Per-(source, asset) scan coverage record. Phase 0 addition."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from fce.models.enums import ScanStatus


class ScanOutcome(BaseModel):
    """Whether a source actually covered an asset — separate from what it found.

    LOAD-BEARING RULE (enforced in code via ``coverage_trustworthy``, not just
    documented): an absence of findings is NOT evidence of safety. A source can
    return zero findings because it scanned and found nothing (``SCANNED``) or
    because it skipped the asset / ran with degraded coverage
    (``SKIPPED``/``PARTIAL``/``ERROR``). Trivy halts vulnerability detection on
    end-of-service-life distros and returns an empty body with no error or
    warning — it reported 0 CVEs on ubuntu:18.04 where Grype reported 131.

    Any downstream code that would infer an asset is "clean" from an absence of
    findings MUST consult scan_outcomes and gate on ``coverage_trustworthy``. Do
    not re-derive that rule inline — call the property so there is one place to
    change it.
    """

    model_config = ConfigDict(extra="forbid")

    source: str
    asset_ref: str  # image digest / target string (identifies the asset pre-resolution)
    status: ScanStatus
    eosl: bool = False  # end-of-service-life distro: coverage is not trustworthy
    os_family: str | None = None
    os_name: str | None = None
    reason: str | None = None  # human-readable why (e.g. "debian 12.7 EOSL")
    finding_count: int = 0
    scanned_at: datetime
    raw: dict[str, Any] = Field(default_factory=dict)

    @property
    def coverage_trustworthy(self) -> bool:
        """True only when a zero ``finding_count`` genuinely means "clean".

        False for PARTIAL/SKIPPED/ERROR and for any EOSL scan, so callers can
        never silently infer safety from an absence of findings.
        """
        return self.status is ScanStatus.SCANNED and not self.eosl
