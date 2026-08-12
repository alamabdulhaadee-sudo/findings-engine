"""Identifier extraction/normalization (Phase 0)."""

from fce.normalize.identifiers import (
    extract_cves,
    extract_cwes,
    extract_ghsas,
    normalize_ghsa,
    primary_vuln_id,
)


def test_extract_cves_uppercased_deduped_ordered() -> None:
    text = "See cve-2023-1234 and CVE-2021-99999, again CVE-2023-1234."
    assert extract_cves(text) == ["CVE-2023-1234", "CVE-2021-99999"]


def test_extract_cves_across_multiple_texts() -> None:
    assert extract_cves("CVE-2020-0001", None, "CVE-2020-0002") == [
        "CVE-2020-0001",
        "CVE-2020-0002",
    ]


def test_extract_cwes() -> None:
    assert extract_cwes("CWE-79 and cwe-352") == ["CWE-79", "CWE-352"]


def test_normalize_ghsa() -> None:
    assert normalize_ghsa("GHSA-MQ26-G339-26XF") == "GHSA-mq26-g339-26xf"
    assert normalize_ghsa("no advisory here") is None


def test_extract_ghsas() -> None:
    assert extract_ghsas("advisory GHSA-mq26-g339-26xf listed") == ["GHSA-mq26-g339-26xf"]


def test_primary_vuln_id_prefers_cve() -> None:
    assert primary_vuln_id(["CVE-2023-1"], ["GHSA-mq26-g339-26xf"]) == "CVE-2023-1"
    assert primary_vuln_id([], ["GHSA-mq26-g339-26xf"]) == "GHSA-mq26-g339-26xf"
    assert primary_vuln_id([], []) is None
