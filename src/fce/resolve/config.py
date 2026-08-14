"""Load ``config/resolution.yaml`` — claim strengths, precedence, the weak-claim
time window, corroboration threshold, and asset-type inference.

Precedence is list order: the ``strong`` list (highest first) followed by the
``weak`` list. It is used both for merge eligibility and for picking an asset's
``primary_identifier``. Defaults mirror the shipped YAML so the resolver still
works if the file is absent (e.g. packaged without ``config/``).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from fce.models import ClaimStrength, IdentityClaimKind

# repo_root/config/resolution.yaml  (this file is repo_root/src/fce/resolve/)
_RESOLUTION_PATH = Path(__file__).resolve().parents[3] / "config" / "resolution.yaml"

_DEFAULT_STRONG = [
    "aws_instance_id",
    "aws_arn",
    "k8s_uid",
    "container_image_digest",
    "mac_address",
    "cloud_resource_id",
    "repo_url",
]
_DEFAULT_WEAK = ["hostname", "fqdn", "private_ip", "public_ip"]
_DEFAULT_TYPE_INFERENCE = {
    "container": ["container_image_digest"],
    "repo": ["repo_url"],
    "host": ["aws_instance_id", "mac_address", "hostname"],
    "cloud_resource": ["aws_arn", "cloud_resource_id"],
}
_FALLBACK_ASSET_TYPE = "host"


@dataclass(frozen=True)
class ResolutionConfig:
    """Immutable view of ``config/resolution.yaml`` with derived lookups."""

    strong_kinds: tuple[IdentityClaimKind, ...]  # precedence order, strongest first
    weak_kinds: tuple[IdentityClaimKind, ...]
    weak_claim_window_hours: float
    weak_corroboration_min: int
    enforce_type_separation: bool
    contradiction_detection: bool
    _precedence: dict[IdentityClaimKind, int]
    _kind_to_type: dict[IdentityClaimKind, str]

    def strength(self, kind: IdentityClaimKind) -> ClaimStrength:
        return ClaimStrength.STRONG if kind in self.strong_kinds else ClaimStrength.WEAK

    def precedence(self, kind: IdentityClaimKind) -> int:
        """Lower = stronger. Unknown kinds sort last (weakest)."""
        return self._precedence.get(kind, len(self._precedence) + 1)

    def type_for_kind(self, kind: IdentityClaimKind) -> str | None:
        return self._kind_to_type.get(kind)

    def asset_type(self, kinds: Iterable[IdentityClaimKind]) -> str:
        """Asset type from the highest-precedence claim kind present.

        Deterministic and equal to the type implied by ``primary_identifier``.
        Falls back to ``host`` when no kind maps to a type.
        """
        best: str | None = None
        best_prec = None
        for kind in kinds:
            mapped = self._kind_to_type.get(kind)
            if mapped is None:
                continue
            prec = self.precedence(kind)
            if best_prec is None or prec < best_prec:
                best, best_prec = mapped, prec
        return best or _FALLBACK_ASSET_TYPE


def _parse_kinds(names: Iterable[str]) -> list[IdentityClaimKind]:
    kinds: list[IdentityClaimKind] = []
    for name in names:
        try:
            kinds.append(IdentityClaimKind(str(name).strip().lower()))
        except ValueError:
            # Unknown kind in config — skip rather than crash resolution.
            continue
    return kinds


@lru_cache(maxsize=1)
def load_resolution_config() -> ResolutionConfig:
    """Load and cache the resolution config (defaults if the file is absent)."""
    raw: dict[str, Any] = {}
    if _RESOLUTION_PATH.exists():
        with _RESOLUTION_PATH.open(encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}

    strengths = raw.get("claim_strength") or {}
    strong_names = (
        strengths.get("strong", _DEFAULT_STRONG) if isinstance(strengths, dict) else _DEFAULT_STRONG
    )
    weak_names = (
        strengths.get("weak", _DEFAULT_WEAK) if isinstance(strengths, dict) else _DEFAULT_WEAK
    )
    strong = tuple(_parse_kinds(strong_names))
    weak = tuple(_parse_kinds(weak_names))

    precedence = {kind: i for i, kind in enumerate([*strong, *weak])}

    type_inference = raw.get("asset_type_inference")
    if not isinstance(type_inference, dict):
        type_inference = _DEFAULT_TYPE_INFERENCE
    kind_to_type: dict[IdentityClaimKind, str] = {}
    for asset_type, kind_names in type_inference.items():
        for kind in _parse_kinds(kind_names or []):
            kind_to_type.setdefault(kind, str(asset_type))

    return ResolutionConfig(
        strong_kinds=strong,
        weak_kinds=weak,
        weak_claim_window_hours=float(raw.get("weak_claim_window_hours", 24)),
        weak_corroboration_min=int(raw.get("weak_corroboration_min", 2)),
        enforce_type_separation=bool(raw.get("enforce_type_separation", True)),
        contradiction_detection=bool(raw.get("contradiction_detection", True)),
        _precedence=precedence,
        _kind_to_type=kind_to_type,
    )
