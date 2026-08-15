"""Failure taxonomy — the highest-value output of the eval harness.

Do not just print numbers: categorize the failures and show concrete examples with
the offending field values, so "I got 0.93 recall" becomes "here is precisely what
the remaining 7% is."

The categories are grounded in **what actually fails at Tier 1+2**, which is a
function of the fingerprint key ``(asset_id, vuln_id, ecosystem, package_canonical)``:

MISSED MERGES (FN) — a true duplicate the deterministic tiers did not collapse:
  - ``cve_ghsa_alias_missing``      one side CVE-*, the other its GHSA-* alias
  - ``advisory_scheme_divergence``  CVE-* vs DLA/DSA/TEMP (Debian) — often no OSV alias
  - ``unfingerprintable``           a side carries no advisory id at all

FALSE MERGES (FP) — a hard negative the system wrongly collapsed (the dangerous
case). With deterministic Tier 2 these should be empty; when non-empty they are
categorized by the key field that collided, or (for asset hard negatives) the
resolver guard that failed.

NOTE for Phase 4: ``version_format_divergence`` and ``paraphrase_beyond_thresh``
are deliberately ABSENT here. Our Tier 2 key excludes version and ignores title, so
those are *catches*, not misses, today. They only become miss categories once Tier
3 (semantic) similarity thresholds enter the picture — add them then.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from fce.models import Finding

Pair = tuple[str, str]


@dataclass
class FailureExample:
    pair: Pair
    detail: dict[str, str]


@dataclass
class Category:
    name: str
    total: int = 0  # full failure count (examples may be capped for display)
    examples: list[FailureExample] = field(default_factory=list)

    def add(self, example: FailureExample) -> None:
        self.total += 1
        self.examples.append(example)


@dataclass
class FailureTaxonomy:
    missed_merges: list[Category]
    false_merges: list[Category]


def _advisory_scheme(vuln_id: str | None) -> str:
    if not vuln_id:
        return "none"
    for prefix in ("CVE-", "GHSA-", "DLA-", "DSA-", "TEMP-"):
        if vuln_id.startswith(prefix):
            return prefix.rstrip("-")
    return "other"


def _classify_missed(a: Finding, b: Finding) -> str:
    sa, sb = _advisory_scheme(a.vuln_id), _advisory_scheme(b.vuln_id)
    schemes = {sa, sb}
    if "none" in schemes:
        return "unfingerprintable"
    if schemes == {"CVE", "GHSA"}:
        return "cve_ghsa_alias_missing"
    if "CVE" in schemes and schemes & {"DLA", "DSA", "TEMP"}:
        return "advisory_scheme_divergence"
    return "other_missed"


def _classify_false_merge(a: Finding, b: Finding) -> str:
    if a.package_ecosystem != b.package_ecosystem:
        return "ecosystem_collision"
    if a.package_name != b.package_name:
        return "package_alias_overreach"
    if a.vuln_id != b.vuln_id:
        return "advisory_collision"
    return "cross_asset_merge"


def _example(a: Finding, b: Finding, category: str) -> FailureExample:
    return FailureExample(
        pair=(a.finding_id, b.finding_id),
        detail={
            "category": category,
            "left": f"{a.source} vuln_id={a.vuln_id} pkg={a.package_name}/{a.package_ecosystem}",
            "right": f"{b.source} vuln_id={b.vuln_id} pkg={b.package_name}/{b.package_ecosystem}",
        },
    )


def _same_cluster(cluster_of: dict[str, str], a: str, b: str) -> bool:
    ca, cb = cluster_of.get(a), cluster_of.get(b)
    return ca is not None and ca == cb


def build_taxonomy(
    findings_by_id: dict[str, Finding],
    issue_of: dict[str, str],
    asset_of: dict[str, str],
    duplicate_pairs: set[Pair],
    hard_negative_pairs: set[Pair],
    asset_hard_negative_pairs: set[Pair],
    *,
    examples_per_category: int = 3,
) -> FailureTaxonomy:
    """Categorize FNs (missed dedup merges) and FPs (false merges)."""
    missed: dict[str, Category] = {}
    for a_id, b_id in sorted(duplicate_pairs):
        if _same_cluster(issue_of, a_id, b_id):
            continue  # merged correctly
        a, b = findings_by_id.get(a_id), findings_by_id.get(b_id)
        if a is None or b is None:
            continue
        cat = _classify_missed(a, b)
        missed.setdefault(cat, Category(cat)).add(_example(a, b, cat))

    false: dict[str, Category] = {}
    for a_id, b_id in sorted(hard_negative_pairs):
        if not _same_cluster(issue_of, a_id, b_id):
            continue  # correctly refused
        a, b = findings_by_id.get(a_id), findings_by_id.get(b_id)
        if a is None or b is None:
            continue
        cat = _classify_false_merge(a, b)
        false.setdefault(cat, Category(cat)).add(_example(a, b, cat))

    # Asset-level false merges (HN5/HN6 collapsed to one resolved asset).
    for a_id, b_id in sorted(asset_hard_negative_pairs):
        if not _same_cluster(asset_of, a_id, b_id):
            continue
        a, b = findings_by_id.get(a_id), findings_by_id.get(b_id)
        if a is None or b is None:
            continue
        cat = "asset_weak_claim_bridge"
        false.setdefault(cat, Category(cat)).add(_example(a, b, cat))

    _cap(missed, examples_per_category)
    _cap(false, examples_per_category)
    return FailureTaxonomy(
        missed_merges=_sorted(missed),
        false_merges=_sorted(false),
    )


def _cap(cats: dict[str, Category], n: int) -> None:
    for cat in cats.values():
        cat.examples = cat.examples[:n]


def _sorted(cats: dict[str, Category]) -> list[Category]:
    return sorted(cats.values(), key=lambda c: (-c.total, c.name))
