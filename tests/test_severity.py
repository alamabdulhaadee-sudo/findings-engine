"""Severity normalization (Phase 0). UNKNOWN is missing data, never a low score."""

from fce.models.enums import SeverityMethod
from fce.normalize.severity import normalize_severity


def test_unknown_is_imputed_neutral_not_low() -> None:
    assert normalize_severity("UNKNOWN") == (50, SeverityMethod.IMPUTED_DEFAULT)
    assert normalize_severity(None) == (50, SeverityMethod.IMPUTED_DEFAULT)
    assert normalize_severity("something weird") == (50, SeverityMethod.IMPUTED_DEFAULT)


def test_label_map() -> None:
    assert normalize_severity("CRITICAL") == (90, SeverityMethod.NATIVE_MAP)
    assert normalize_severity("HIGH") == (75, SeverityMethod.NATIVE_MAP)
    assert normalize_severity("MEDIUM") == (50, SeverityMethod.NATIVE_MAP)
    assert normalize_severity("LOW") == (25, SeverityMethod.NATIVE_MAP)
    assert normalize_severity("NEGLIGIBLE") == (10, SeverityMethod.NATIVE_MAP)


def test_case_insensitive_labels() -> None:
    assert normalize_severity("High") == normalize_severity("HIGH")
    assert normalize_severity("negligible")[0] == 10


def test_cvss_preferred_over_label() -> None:
    # Even if the native label disagrees, a CVSS base score wins (source-independent).
    assert normalize_severity("LOW", cvss_base_score=9.8) == (98, SeverityMethod.CVSS)
    assert normalize_severity(None, cvss_base_score=3.7) == (37, SeverityMethod.CVSS)


def test_cvss_clamped() -> None:
    assert normalize_severity(None, cvss_base_score=10.0) == (100, SeverityMethod.CVSS)
    assert normalize_severity(None, cvss_base_score=0.0) == (0, SeverityMethod.CVSS)
