"""Real, labeled GHSA/CVE duplicate pairs from production PyPI scans.

For the SAME vulnerability on the SAME package (`pip` / `setuptools` / `wheel`) on
the SAME asset, Trivy reports the CVE while Grype reports the OSV-resolved GHSA
alias. All 11 GHSA IDs resolve through OSV to a CVE present in the Trivy set
(11/11, non-positional — recoverable only by alias lookup). These are genuine
duplicates and SHOULD collapse into one issue.

Tier 2's fingerprint keys on the scanner's primary advisory id
(`Finding.vuln_id`), so a CVE and its GHSA alias hash to DIFFERENT fingerprints
and do NOT merge in Phase 0. That is intended: there is no alias resolution yet,
and adding one here would be probabilistic-before-deterministic (P4).

This module pins the gap two ways:

* ``test_tier2_currently_keeps_ghsa_cve_aliases_apart`` — asserts the current
  reality (the 11 pairs do NOT merge under Tier 2). Passes today.
* ``test_known_ghsa_cve_pairs_should_merge`` — asserts the desired end state (they
  DO merge). ``xfail(strict=True)`` today; Phase 4's OSV alias resolution to a
  canonical vuln id makes it pass, at which point the marker MUST be removed.

See data/fixtures/known_duplicate_pairs.csv and docs/normalization-notes.md.
"""

import csv
from pathlib import Path

import pytest

from fce.normalize.fingerprint import vuln_fingerprint
from fce.normalize.packages import canonicalize_package

_CSV = Path(__file__).resolve().parents[1] / "data" / "fixtures" / "known_duplicate_pairs.csv"

# Both scanners examined the same asset in every pair; a fixed asset id isolates
# the advisory-scheme difference as the only thing driving the fingerprint apart.
_ASSET = "asset-osv-fixture"


def _load_pairs() -> list[dict[str, str]]:
    with _CSV.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _fingerprints(row: dict[str, str]) -> tuple[str, str]:
    """Tier 2 fingerprints for the Trivy (CVE) and Grype (GHSA) sides of a pair."""
    name, eco = canonicalize_package(row["package"], row["ecosystem"])
    fp_trivy = vuln_fingerprint(_ASSET, row["trivy_id"], eco, name)
    fp_grype = vuln_fingerprint(_ASSET, row["grype_id"], eco, name)
    return fp_trivy, fp_grype


_PAIRS = _load_pairs()


def test_fixture_is_well_formed() -> None:
    # Guard the premise of the xfail below: 11 CVE/GHSA pairs on the pypi layer.
    assert len(_PAIRS) == 11
    assert all(r["ecosystem"] == "pypi" for r in _PAIRS)
    assert all(r["trivy_id"].startswith("CVE-") for r in _PAIRS)
    assert all(r["grype_id"].startswith("GHSA-") for r in _PAIRS)


@pytest.mark.parametrize("row", _PAIRS, ids=lambda r: f"{r['package']}:{r['grype_id']}")
def test_tier2_currently_keeps_ghsa_cve_aliases_apart(row: dict[str, str]) -> None:
    # CURRENT reality: differing advisory ids -> differing fingerprints -> no merge.
    fp_trivy, fp_grype = _fingerprints(row)
    assert fp_trivy != fp_grype


@pytest.mark.xfail(
    strict=True,
    reason="Phase 4: OSV alias resolution to a canonical vuln id is not yet "
    "implemented. Tier 2 keys on the raw advisory id, so a CVE and its GHSA alias "
    "do not merge. Remove this marker when Phase 4 lands and this starts passing.",
)
@pytest.mark.parametrize("row", _PAIRS, ids=lambda r: f"{r['package']}:{r['grype_id']}")
def test_known_ghsa_cve_pairs_should_merge(row: dict[str, str]) -> None:
    # DESIRED end state: each real duplicate pair shares one Tier 2 fingerprint.
    fp_trivy, fp_grype = _fingerprints(row)
    assert fp_trivy == fp_grype
