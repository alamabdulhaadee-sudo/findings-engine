"""Extraction and normalization of vulnerability identifiers: CVE, CWE, GHSA.

GHSA and CVE IDs alias each other; both are kept, and the CVE is treated as
primary when present (``primary_vuln_id``). Order is preserved and duplicates
removed so the result is deterministic.
"""

import re

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_GHSA_RE = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}", re.IGNORECASE)


def _ordered_unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def extract_cves(*texts: str | None) -> list[str]:
    """Return canonical (uppercase) CVE IDs found across ``texts``, order-preserving."""
    out: list[str] = []
    for text in texts:
        if text:
            out.extend(m.upper() for m in _CVE_RE.findall(text))
    return _ordered_unique(out)


def extract_cwes(*texts: str | None) -> list[str]:
    """Return canonical (uppercase) CWE IDs found across ``texts``, order-preserving."""
    out: list[str] = []
    for text in texts:
        if text:
            out.extend(m.upper() for m in _CWE_RE.findall(text))
    return _ordered_unique(out)


def normalize_ghsa(value: str) -> str | None:
    """Return the canonical ``GHSA-xxxx-xxxx-xxxx`` form (lowercase body) or None."""
    match = _GHSA_RE.search(value)
    if match is None:
        return None
    return "GHSA-" + match.group(0).split("-", 1)[1].lower()


def extract_ghsas(*texts: str | None) -> list[str]:
    """Return canonical GHSA IDs found across ``texts``, order-preserving."""
    out: list[str] = []
    for text in texts:
        if not text:
            continue
        for match in _GHSA_RE.findall(text):
            out.append("GHSA-" + match.split("-", 1)[1].lower())
    return _ordered_unique(out)


def primary_vuln_id(cve_ids: list[str], ghsa_ids: list[str] | None = None) -> str | None:
    """The identifier to key/display on: the first CVE if any, else the first GHSA."""
    if cve_ids:
        return cve_ids[0]
    if ghsa_ids:
        return ghsa_ids[0]
    return None
