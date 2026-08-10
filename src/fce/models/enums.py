"""Enumerations for the canonical data model.

Verbatim from MASTER-CONTEXT §5 except where marked "Phase 0 addition". The
additions (SeverityMethod, FixState, ScanStatus) are justified empirically in
docs/normalization-notes.md and recorded as deviations in docs/STATE.md.
"""

from enum import Enum


class ClaimStrength(str, Enum):
    STRONG = "strong"  # globally unique, safe to merge on alone
    WEAK = "weak"  # needs corroboration (hostname, IP, short name)


class IdentityClaimKind(str, Enum):
    AWS_INSTANCE_ID = "aws_instance_id"
    AWS_ARN = "aws_arn"
    K8S_UID = "k8s_uid"
    CONTAINER_IMAGE_DIGEST = "container_image_digest"
    MAC_ADDRESS = "mac_address"
    HOSTNAME = "hostname"
    FQDN = "fqdn"
    PRIVATE_IP = "private_ip"
    PUBLIC_IP = "public_ip"
    REPO_URL = "repo_url"
    CLOUD_RESOURCE_ID = "cloud_resource_id"


class ProvenanceClaimKind(str, Enum):
    AMI_ID = "ami_id"
    BASE_IMAGE_DIGEST = "base_image_digest"
    IAC_MODULE = "iac_module"
    HELM_CHART = "helm_chart"
    PACKAGE_MANIFEST = "package_manifest"
    PIPELINE_ID = "pipeline_id"


class FindingType(str, Enum):
    VULNERABILITY = "vulnerability"  # OCSF 2002
    MISCONFIGURATION = "misconfiguration"  # OCSF 2003
    SAST = "sast"  # OCSF 2002 variant
    DETECTION = "detection"  # OCSF 2004
    SECRET = "secret"


class SeverityMethod(str, Enum):
    """How ``Finding.severity_normalized`` was derived. Phase 0 addition.

    Records the provenance of the score so that issue-level aggregation (Phase 6)
    can prefer a source that actually measured severity over one whose value was
    imputed. See docs/normalization-notes.md: Trivy and Grype disagree on 49% of
    matched pairs, and UNKNOWN is missing data — not a real low severity.
    """

    CVSS = "cvss"  # CVSS base score x10; source-independent
    NATIVE_MAP = "native_map"  # mapped from the scanner's severity label
    IMPUTED_DEFAULT = "imputed_default"  # no data (UNKNOWN/missing) -> neutral 50


class FixState(str, Enum):
    """Whether a fix is available. Phase 0 addition.

    ``NOT_FIXED`` (no fix exists) is a distinct, *known* state from ``UNKNOWN``.
    Distinguishing them matters for prioritization: an unfixable finding is not
    the same as one whose fix status was never determined.
    """

    FIXED = "fixed"
    NOT_FIXED = "not_fixed"
    WONT_FIX = "wont_fix"
    UNKNOWN = "unknown"


class ScanStatus(str, Enum):
    """Per-(source, asset) scan coverage outcome. Phase 0 addition.

    Only ``SCANNED`` licenses inferring "clean" from an absence of findings. See
    ``ScanOutcome`` and docs/normalization-notes.md (Trivy silently returns 0
    findings on EOSL distros).
    """

    SCANNED = "scanned"  # ran with full coverage; zero findings => genuinely clean
    PARTIAL = "partial"  # ran but coverage limited (e.g. EOSL distro)
    SKIPPED = "skipped"  # did not meaningfully scan
    ERROR = "error"  # scan failed
