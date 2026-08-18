"""Control-ID canonicalization (Phase 3): AVD reconciliation + curated fallback."""

from fce.normalize.controls import ControlsMap, default_controls_map, to_avd_id

_RAW = {
    "controls": {
        "SG_UNRESTRICTED_INGRESS": {
            "title": "Security group allows unrestricted ingress",
            "cis": "5.2",
            "nist_800_53": ["SC-7"],
            "mappings": {"avd": ["AVD-AWS-0107"], "checkov": ["CKV_AWS_24"]},
        }
    }
}


def test_to_avd_id_normalizes_both_tool_forms() -> None:
    # tfsec emits the AVD- form, Trivy the bare form; both must land on one id.
    assert to_avd_id("AVD-AWS-0107") == "AVD-AWS-0107"
    assert to_avd_id("AWS-0107") == "AVD-AWS-0107"
    assert to_avd_id("avd-aws-0107") == "AVD-AWS-0107"
    assert to_avd_id("B608") is None  # not an AVD id
    assert to_avd_id("") is None


def test_curated_key_wins_for_mapped_rule() -> None:
    cm = ControlsMap(_RAW)
    # tfsec (AVD- form) and trivy-iac (bare form) both resolve to the curated key.
    assert cm.canonical("tfsec", "AVD-AWS-0107") == "SG_UNRESTRICTED_INGRESS"
    assert cm.canonical("trivy-iac", "AWS-0107") == "SG_UNRESTRICTED_INGRESS"
    assert cm.is_curated("SG_UNRESTRICTED_INGRESS")
    assert cm.framework_refs("SG_UNRESTRICTED_INGRESS")["cis"] == "5.2"


def test_uncurated_avd_falls_back_to_bare_avd_id() -> None:
    cm = ControlsMap(_RAW)
    # Not in the map, but a real AVD id -> the id itself is a cross-tool canonical.
    assert cm.canonical("tfsec", "AVD-AWS-0178") == "AVD-AWS-0178"
    assert cm.canonical("trivy-iac", "AWS-0178") == "AVD-AWS-0178"
    assert not cm.is_curated("AVD-AWS-0178")  # fingerprint-covered, not curated
    assert cm.framework_refs("AVD-AWS-0178") == {}


def test_non_avd_non_curated_returns_none() -> None:
    cm = ControlsMap(_RAW)
    assert cm.canonical("bandit", "B608") is None
    assert cm.canonical("tfsec", None) is None
    assert not cm.is_curated(None)


def test_default_map_reconciles_tfsec_and_trivy_on_shipped_config() -> None:
    cm = default_controls_map()
    # The load-bearing property on the real committed controls_map.yaml.
    assert cm.canonical("tfsec", "AVD-AWS-0107") == cm.canonical("trivy-iac", "AWS-0107")
    assert cm.canonical("tfsec", "AVD-AWS-0107") is not None
