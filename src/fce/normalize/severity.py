"""Severity normalization to a 0-100 integer, with derivation provenance.

MEASURED (docs/normalization-notes.md): Trivy and Grype disagree on severity for
49% of matched (CVE, package) pairs; Grype escalates far more than it de-escalates
and emits a ``Negligible`` tier Trivy never uses. So severity is kept PER SOURCE
(one value per Finding) and never collapsed to a single canonical label here.

Priority (source-independent first):
  1. CVSS base score x10        -> method=cvss           (sidesteps the disagreement)
  2. native severity label map  -> method=native_map
  3. no usable data             -> 50, method=imputed_default

UNKNOWN is MISSING DATA, not a low severity, so it is NOT in the label map and
falls through to the neutral imputed default (50) — never a low bucket. Eight
findings Trivy rates HIGH are UNKNOWN in Grype; scoring those low would silently
hide them. The imputed flag lets issue-level aggregation (Phase 6) prefer a source
that actually measured severity.
"""

from fce.models.enums import SeverityMethod

# Case-folded native labels -> 0-100. UNKNOWN is intentionally absent (see module
# docstring). NEGLIGIBLE/INFO come from Grype/other scanners; the rest are common.
_LABEL_MAP: dict[str, int] = {
    "CRITICAL": 90,
    "HIGH": 75,
    "MEDIUM": 50,
    "LOW": 25,
    "NEGLIGIBLE": 10,
    "INFO": 10,
}

_IMPUTED_DEFAULT = 50


def normalize_severity(
    native_label: str | None,
    cvss_base_score: float | None = None,
) -> tuple[int, SeverityMethod]:
    """Return ``(severity_normalized 0-100, method)``.

    Prefer a CVSS base score when present; else map the native label; else impute
    the neutral default and flag it, so downstream never treats missing data as a
    genuine low score.
    """
    if cvss_base_score is not None:
        score = max(0, min(100, round(cvss_base_score * 10)))
        return score, SeverityMethod.CVSS
    if native_label is not None:
        mapped = _LABEL_MAP.get(native_label.strip().upper())
        if mapped is not None:
            return mapped, SeverityMethod.NATIVE_MAP
    return _IMPUTED_DEFAULT, SeverityMethod.IMPUTED_DEFAULT
