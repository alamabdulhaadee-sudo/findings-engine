"""Evaluation metrics: pairwise dedup, B-cubed clustering, asset confusion.

All functions are pure — they take predicted structures (issue membership, the
resolver's finding->asset map) and ground truth, and return numbers. The harness
owns running the pipeline and I/O.

Design choices defended in docs/plans/PHASE-2-synthetic-data-eval.md:

- **Pairwise scoring is restricted to the labeled universe** (the union of
  ``duplicate_pairs`` and ``hard_negative_pairs``). Pairs the generator did not
  label are not scored — real dupe-truth is never derived from the fingerprint key
  (that would make precision trivially 1.0).
- **Per-tier by re-running at each cutoff**, not by attributing FNs to a tier: the
  harness computes membership at ``tiers={1}`` and ``{1,2}`` and passes each here.
- **B-cubed, not ARI** — ARI degrades with the many singletons that dominate here.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from fce.models import Issue

Pair = tuple[str, str]


@dataclass(frozen=True)
class PairwiseMetrics:
    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if not p or not r:
            return None
        return 2 * p * r / (p + r)


@dataclass(frozen=True)
class BCubed:
    precision: float
    recall: float

    @property
    def f1(self) -> float:
        if not (self.precision + self.recall):
            return 0.0
        return 2 * self.precision * self.recall / (self.precision + self.recall)


@dataclass(frozen=True)
class AssetConfusion:
    apparent: int
    resolved: int
    truth: int
    false_merge_clusters: int  # predicted assets spanning >1 true asset
    false_split_clusters: int  # true assets spread across >1 predicted asset


def finding_to_issue(issues: list[Issue]) -> dict[str, str]:
    """Map each member finding_id to its issue_id."""
    out: dict[str, str] = {}
    for issue in issues:
        for fid in issue.member_finding_ids:
            out[fid] = issue.issue_id
    return out


def _same_cluster(cluster_of: dict[str, str], a: str, b: str) -> bool:
    ca, cb = cluster_of.get(a), cluster_of.get(b)
    return ca is not None and ca == cb


def pairwise(
    cluster_of: dict[str, str],
    duplicate_pairs: set[Pair],
    hard_negative_pairs: set[Pair],
) -> PairwiseMetrics:
    """Pairwise TP/FP/FN over the labeled universe.

    A duplicate pair is a TP if both findings land in one cluster (issue), else FN.
    A hard-negative pair merged into one cluster is an FP — the dangerous case.
    """
    tp = sum(1 for a, b in duplicate_pairs if _same_cluster(cluster_of, a, b))
    fn = len(duplicate_pairs) - tp
    fp = sum(1 for a, b in hard_negative_pairs if _same_cluster(cluster_of, a, b))
    return PairwiseMetrics(tp=tp, fp=fp, fn=fn)


class _UnionFind:
    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self._parent.setdefault(x, x)
        root = x
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[x] != root:  # path compression
            self._parent[x], x = root, self._parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            # deterministic: attach the lexicographically larger root under the smaller
            lo, hi = sorted((ra, rb))
            self._parent[hi] = lo


def true_issue_clusters(finding_ids: set[str], duplicate_pairs: set[Pair]) -> dict[str, str]:
    """Ground-truth issue clustering: connected components of ``duplicate_pairs``.

    Findings in no duplicate pair are their own (singleton) cluster. Restricted to
    ``finding_ids`` so callers can score, e.g., synthetic vuln findings only.
    """
    uf = _UnionFind()
    for fid in finding_ids:
        uf.find(fid)
    for a, b in duplicate_pairs:
        if a in finding_ids and b in finding_ids:
            uf.union(a, b)
    return {fid: uf.find(fid) for fid in finding_ids}


def bcubed(pred: dict[str, str], truth: dict[str, str]) -> BCubed:
    """Item-averaged B-cubed precision/recall over items present in both maps.

    For each item: precision = |pred_cluster ∩ true_cluster| / |pred_cluster|,
                   recall    = |pred_cluster ∩ true_cluster| / |true_cluster|.
    """
    items = [i for i in pred if i in truth]
    if not items:
        return BCubed(precision=0.0, recall=0.0)
    pred_members: dict[str, set[str]] = defaultdict(set)
    true_members: dict[str, set[str]] = defaultdict(set)
    for i in items:
        pred_members[pred[i]].add(i)
        true_members[truth[i]].add(i)
    p_sum = 0.0
    r_sum = 0.0
    for i in items:
        pc = pred_members[pred[i]]
        tc = true_members[truth[i]]
        inter = len(pc & tc)
        p_sum += inter / len(pc)
        r_sum += inter / len(tc)
    n = len(items)
    return BCubed(precision=p_sum / n, recall=r_sum / n)


def asset_confusion(
    pred_asset: dict[str, str],
    truth_asset: dict[str, str],
    apparent: int,
) -> AssetConfusion:
    """False-merge / false-split counts over findings present in both maps."""
    items = [i for i in pred_asset if i in truth_asset]
    pred_to_truth: dict[str, set[str]] = defaultdict(set)
    truth_to_pred: dict[str, set[str]] = defaultdict(set)
    for i in items:
        pred_to_truth[pred_asset[i]].add(truth_asset[i])
        truth_to_pred[truth_asset[i]].add(pred_asset[i])
    false_merge = sum(1 for truths in pred_to_truth.values() if len(truths) > 1)
    false_split = sum(1 for preds in truth_to_pred.values() if len(preds) > 1)
    return AssetConfusion(
        apparent=apparent,
        resolved=len(pred_to_truth),
        truth=len(truth_to_pred),
        false_merge_clusters=false_merge,
        false_split_clusters=false_split,
    )


def reduction_ratio(n_findings: int, n_issues: int) -> float:
    return n_findings / n_issues if n_issues else 0.0
