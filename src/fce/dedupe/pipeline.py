"""Findings -> Issues: run Tier 1 (exact) then Tier 2 (fingerprint).

Conservation is a hard invariant: every input finding ends in exactly one issue,
including findings that cannot be fingerprinted — those become singleton issues in
the ``unfingerprintable`` bucket and are counted, never dropped.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from fce.dedupe.issue_builder import build_issue
from fce.dedupe.tier1_exact import tier1_representatives
from fce.dedupe.tier2_fingerprint import fingerprint
from fce.models import Finding, Issue, MergeDecision


@dataclass
class DedupResult:
    issues: list[Issue]
    decisions: list[MergeDecision]
    input_findings: int
    tier1_collapsed: int
    unfingerprintable: int
    finding_to_asset: dict[str, str] = field(default_factory=dict)

    @property
    def reduction_ratio(self) -> float:
        return self.input_findings / len(self.issues) if self.issues else 0.0

    def per_asset(self) -> dict[str, tuple[int, int]]:
        """asset_id -> (findings, issues). Findings counted from the map so Tier 1
        collapses are included; issues counted from the built issues."""
        findings_per: dict[str, int] = defaultdict(int)
        for aid in self.finding_to_asset.values():
            findings_per[aid] += 1
        issues_per: dict[str, int] = defaultdict(int)
        for issue in self.issues:
            issues_per[issue.asset_id] += 1
        return {aid: (findings_per.get(aid, 0), issues_per.get(aid, 0)) for aid in findings_per}


def run_dedup(
    findings: list[Finding],
    finding_to_asset: dict[str, str],
    *,
    tiers: set[int],
) -> DedupResult:
    """Collapse findings into issues. ``tiers`` selects which stages run; Tier 1
    always runs, Tier 2 runs when ``2 in tiers``."""
    reps, tier1_collapsed = tier1_representatives(findings)

    issues: list[Issue] = []
    decisions: list[MergeDecision] = []

    if 2 in tiers:
        # Group by fingerprint ALONE: the fingerprint already encodes the asset for
        # vulnerabilities (so different assets stay separate) and the repo for SAST
        # (so the same flaw vendored into two images is one repo-scoped issue).
        groups: dict[str, list[Finding]] = defaultdict(list)
        unkeyable: list[Finding] = []
        for f in reps:
            fp = fingerprint(f, finding_to_asset.get(f.finding_id, ""))
            if fp is None:
                unkeyable.append(f)
            else:
                groups[fp].append(f)

        for fp, members in sorted(groups.items()):
            member_assets = {finding_to_asset.get(f.finding_id, "") for f in members}
            # vuln issues have one asset; a repo-scoped SAST issue may span several —
            # pick the lowest deterministically for the Issue's nominal asset_id.
            issue_asset = member_assets.pop() if len(member_assets) == 1 else min(member_assets)
            issue = build_issue(fp, issue_asset, members)
            issues.append(issue)
            decisions.extend(issue.merge_decisions)
    else:
        # Tier 1 only: each exact-deduped finding is its own issue.
        unkeyable = reps

    unfingerprintable = 0
    for f in sorted(unkeyable, key=lambda f: f.finding_id):
        asset_id = finding_to_asset.get(f.finding_id, "")
        # keyed on finding_id => never merges; counted, not dropped
        issues.append(build_issue(f"unfingerprintable:{f.finding_id}", asset_id, [f]))
        unfingerprintable += 1

    issues.sort(key=lambda i: i.issue_id)
    return DedupResult(
        issues=issues,
        decisions=decisions,
        input_findings=len(findings),
        tier1_collapsed=tier1_collapsed,
        unfingerprintable=unfingerprintable,
        finding_to_asset=finding_to_asset,
    )
