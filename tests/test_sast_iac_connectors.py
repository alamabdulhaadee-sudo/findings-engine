"""Phase 3 connectors: Semgrep/Bandit (SAST) + tfsec/Trivy-IaC (misconfiguration).

The load-bearing claims: cross-tool duplicates collapse (Semgrep↔Bandit on one
sink; tfsec↔Trivy-IaC on one check via AVD reconciliation), and distinct problems
do NOT (different sink, different resource under one control — P5).
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from fce.connectors import CONNECTORS, IngestContext
from fce.dedupe.tier2_fingerprint import fingerprint
from fce.models import ClaimStrength, FindingType, IdentityClaimKind
from fce.normalize.controls import default_controls_map

FIX = Path("data/fixtures")
_ASSET = "asset-under-test"


def _read(source: str, name: str, repo_url: str | None = None):  # type: ignore[no-untyped-def]
    payload = json.loads((FIX / source / name).read_text())
    ctx = IngestContext(
        target=name, scanned_at=datetime(2026, 8, 15, tzinfo=UTC), repo_url=repo_url
    )
    return CONNECTORS[source].read(payload, ctx)


# ----- SAST ------------------------------------------------------------------


def test_semgrep_emits_sast_with_strong_repo_claim() -> None:
    res = _read("semgrep", "sample.sarif", repo_url="fixture-repo")
    assert res.findings and not res.quarantined
    f = next(f for f in res.findings if f.cwe_ids == ["CWE-89"])
    assert f.finding_type is FindingType.SAST
    assert f.file_path == "app.py"
    (claim,) = f.identity_claims
    assert claim.kind is IdentityClaimKind.REPO_URL
    assert claim.strength is ClaimStrength.STRONG
    assert claim.value == "fixture-repo"


def test_bandit_emits_cwe_from_issue_cwe() -> None:
    res = _read("bandit", "sample.json", repo_url="fixture-repo")
    assert res.findings and not res.quarantined
    sqli = next(f for f in res.findings if f.rule_id == "B608")
    assert sqli.finding_type is FindingType.SAST
    assert sqli.cwe_ids == ["CWE-89"]
    assert sqli.file_path == "app.py"


def test_semgrep_bandit_same_sink_merges() -> None:
    # Same repo + file + CWE + reformat-invariant statement -> one issue. This is
    # the cross-tool SAST dedup the phase exists to prove.
    s = _read("semgrep", "sample.sarif", repo_url="fixture-repo").findings
    b = _read("bandit", "sample.json", repo_url="fixture-repo").findings
    s_sqli = next(f for f in s if f.cwe_ids == ["CWE-89"])
    b_sqli = next(f for f in b if f.cwe_ids == ["CWE-89"])
    assert s_sqli.snippet_hash is not None
    assert s_sqli.snippet_hash == b_sqli.snippet_hash  # statement converges cross-tool
    assert fingerprint(s_sqli, _ASSET) == fingerprint(b_sqli, _ASSET)


def test_semgrep_different_sinks_do_not_merge() -> None:
    # SQLi vs weak-hash are two problems two lines apart — must stay distinct (P5).
    s = _read("semgrep", "sample.sarif", repo_url="fixture-repo").findings
    sqli = next(f for f in s if f.cwe_ids == ["CWE-89"])
    weakhash = next(f for f in s if f.cwe_ids == ["CWE-327"])
    assert fingerprint(sqli, _ASSET) != fingerprint(weakhash, _ASSET)


# ----- misconfiguration ------------------------------------------------------


def test_tfsec_canonicalizes_curated_and_bare_avd() -> None:
    res = _read("tfsec", "sample.json", repo_url="terragoat")
    cm = default_controls_map()
    by_res = {f.resource: f for f in res.findings}
    assert by_res["aws_security_group.web-node"].control_id == cm.canonical("tfsec", "AVD-AWS-0107")
    assert cm.is_curated(by_res["aws_security_group.web-node"].control_id)
    # uncurated but AVD -> bare id, still fingerprintable
    assert by_res["aws_vpc.default"].control_id == "AVD-AWS-0178"
    assert not cm.is_curated("AVD-AWS-0178")


def test_tfsec_drops_passed_checks() -> None:
    res = _read("tfsec", "sample.json", repo_url="terragoat")
    assert all(f.resource != "aws_s3_bucket.ok" for f in res.findings)  # status==1 skipped


def test_trivyiac_drops_passed_and_keeps_fail() -> None:
    res = _read("trivy-iac", "sample.json", repo_url="terragoat")
    resources = {f.resource for f in res.findings}
    assert "aws_security_group.web-node" in resources
    assert "aws_s3_bucket.ok" not in resources  # Status == PASS skipped


def test_tfsec_trivyiac_corroborate_same_check() -> None:
    # tfsec (AVD-AWS-0107) and Trivy-IaC (AWS-0107) on the same file+resource must
    # produce ONE fingerprint through the real dedup path — 2-way corroboration.
    tf = _read("tfsec", "sample.json", repo_url="terragoat").findings
    tv = _read("trivy-iac", "sample.json", repo_url="terragoat").findings
    tf_sg = next(f for f in tf if f.resource == "aws_security_group.web-node")
    tv_sg = next(f for f in tv if f.resource == "aws_security_group.web-node")
    assert tf_sg.file_path == tv_sg.file_path == "terraform/aws/ec2.tf"
    assert tf_sg.control_id == tv_sg.control_id
    assert fingerprint(tf_sg, _ASSET) == fingerprint(tv_sg, _ASSET)


def test_misconfig_same_control_different_resource_no_merge() -> None:
    # Two security groups both failing AVD-AWS-0107 are two fixes, not one (P5):
    # this is why the key is (asset, control, file, resource), not (asset, control).
    tf = _read("tfsec", "sample.json", repo_url="terragoat").findings
    web = next(f for f in tf if f.resource == "aws_security_group.web-node")
    default = next(f for f in tf if f.resource == "aws_security_group.default")
    assert web.control_id == default.control_id  # same check
    assert fingerprint(web, _ASSET) != fingerprint(default, _ASSET)  # different resource
