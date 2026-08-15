"""Control-ID canonicalization for misconfiguration findings (Phase 3).

Checkov, tfsec, Trivy-IaC and Security Hub name the *same* misconfiguration with
different rule IDs. ``control_id`` is the canonical identifier the misconfiguration
fingerprint keys on (with file + resource), so cross-tool duplicates collapse.

**AVD reconciliation is the load-bearing join.** tfsec and Trivy-IaC are both Aqua
tools and both speak Aqua Vulnerability Database (AVD) ids — tfsec emits the AVD
form ``AVD-AWS-0099`` and Trivy emits the bare form ``AWS-0099``. Normalizing both
to ``AVD-AWS-0099`` is what makes them merge, and it works for the *whole* shared
set without any hand-authored mapping.

**AVD-id fallback (decision, docs/STATE.md).** ``canonical`` returns, in order:
1. a curated internal key (``S3_PUBLIC_READ``) when ``controls_map.yaml`` maps the
   rule — these carry human names and CIS / NIST 800-53 refs for Phase-6 scoring;
2. else the normalized **AVD id itself** — a genuine cross-tool canonical, so
   requiring a hand-written name before tfsec and Trivy may merge would make
   curation a prerequisite for *correctness* rather than *enrichment*;
3. else ``None`` (no AVD form, e.g. a tool-proprietary id) — the finding still
   ingests but does not fingerprint (counted, never silently dropped).

Two coverage numbers fall out and must be reported separately (docs/METRICS.md),
never blended: **fingerprint coverage** (``control_id`` resolvable, ≈100% — the
gate) and **curated coverage** (mapped to a named control with framework refs, the
smaller enrichment number with a Phase-6 target). The curated map's unique value
over bare AVD ids is folding in *non-Aqua* vendors (Security Hub ``S3.2``, checkov
``CKV_AWS_20``), which lands when the cloud sources arrive.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

# repo_root/config/controls_map.yaml  (this file is repo_root/src/fce/normalize/)
_CONTROLS_PATH = Path(__file__).resolve().parents[3] / "config" / "controls_map.yaml"

# <PROV>-<NNNN>, optionally already AVD-prefixed. PROV is AWS/AZU/GCP/KUBE/DIG/...
_AVD_RE = re.compile(r"^(?:AVD-)?([A-Z]+)-(\d{3,5})$")


def to_avd_id(rule_id: str) -> str | None:
    """``AWS-0099`` / ``avd-aws-0099`` -> ``AVD-AWS-0099``; non-AVD ids -> ``None``."""
    m = _AVD_RE.match(rule_id.strip().upper())
    return f"AVD-{m.group(1)}-{m.group(2)}" if m else None


def _norm_rule_id(rule_id: str) -> str:
    return rule_id.strip().upper()


class ControlsMap:
    """Reverse index from ``(tool, rule_id)`` onto canonical control ids."""

    def __init__(self, raw: dict[str, Any]) -> None:
        self._index: dict[tuple[str, str], str] = {}
        self._refs: dict[str, dict[str, Any]] = {}
        for key, spec in (raw.get("controls") or {}).items():
            spec = spec or {}
            self._refs[key] = {
                "title": spec.get("title"),
                "cis": spec.get("cis"),
                "nist_800_53": spec.get("nist_800_53") or [],
            }
            for tool, rule_ids in (spec.get("mappings") or {}).items():
                tool_l = str(tool).lower()
                for rid in rule_ids or []:
                    # index both the raw-normalized id and its AVD form (if any), so
                    # a map that lists AVD-AWS-0091 also matches trivy's AWS-0091.
                    norm = _norm_rule_id(str(rid))
                    self._index[(tool_l, norm)] = key
                    avd = to_avd_id(str(rid))
                    if avd:
                        self._index[("avd", avd)] = key

    @classmethod
    def load(cls, path: str | Path | None = None) -> ControlsMap:
        p = Path(path) if path else _CONTROLS_PATH
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else {}
        return cls(raw or {})

    def canonical(self, tool: str, rule_id: str | None) -> str | None:
        """Return the canonical control id: curated key, else AVD id, else None."""
        if not rule_id:
            return None
        norm = _norm_rule_id(rule_id)
        curated = self._index.get((str(tool).lower(), norm))
        if curated:
            return curated
        avd = to_avd_id(rule_id)
        if avd:
            # curated mapping registered under the AVD form, else the AVD id itself
            return self._index.get(("avd", avd), avd)
        return None

    def is_curated(self, control_id: str | None) -> bool:
        """True if ``control_id`` is a named internal control (has framework refs),
        False for a bare AVD-id fallback or None. Drives the curated-coverage metric."""
        return bool(control_id) and control_id in self._refs

    def framework_refs(self, control_id: str | None) -> dict[str, Any]:
        """``{title, cis, nist_800_53}`` for a curated control; ``{}`` for a bare
        AVD id or unknown key."""
        if not control_id:
            return {}
        return dict(self._refs.get(control_id, {}))


@lru_cache(maxsize=1)
def default_controls_map() -> ControlsMap:
    """The process-wide ``config/controls_map.yaml`` (loaded once)."""
    return ControlsMap.load()
