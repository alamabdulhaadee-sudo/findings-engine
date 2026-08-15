"""Seeded, labeled synthetic finding generator (Phase 2).

Amplifies real Trivy/Grype output to volume while emitting ground-truth duplicate
pairs, hard negatives, and asset-resolution labels. Determinism is the whole
point: one ``random.Random(seed)`` drives every choice and every timestamp is an
offset from a fixed base — so the same seed reproduces byte-identical output and
the confusion matrix is reproducible (the Phase-2 gate).

Honesty (docs/plans/PHASE-2 + this session's locked decisions):

- **Vuln findings carry the dedup metrics.** SAST/misconfig fields are not
  rehydrated by the store until Phase 3, so their dedup would measure a schema
  gap. Identity-only DETECTION probes exist solely to exercise asset resolution.
- **The advisory-alias rate is an INPUT grounded in data, not a dial.** Phase 0
  found 11 GHSA/CVE pairs among 203 shared CVEs on python:3.8-slim (~5%); that is
  ``P_PYPI_ALIAS``. The Debian rate is a documented estimate. Whatever recall
  results is the finding — the mix is reported next to it, never tuned to a target.
- **Package aliasing follows P5.** Names run through the real
  ``canonicalize_package``: case-folding is a duplicate Tier 2 catches (M6);
  sibling binaries (``openssl``/``libssl1.1``) are a hard negative (HN2).

The mutation list (M1-M10) and hard-negative catalogue (HN1-HN7) are documented in
docs/plans/optimized-imagining-platypus.md and the module comments below.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from fce.models import (
    Finding,
    FindingType,
    FixState,
    IdentityClaim,
    IdentityClaimKind,
    ProvenanceClaim,
    ProvenanceClaimKind,
    SeverityMethod,
    compute_finding_id,
)
from fce.normalize.packages import canonicalize_package
from fce.resolve.config import ResolutionConfig, load_resolution_config

Pair = tuple[str, str]

# --- calibration constants (documented inputs, not dials) --------------------
_BASE_TIME = datetime(2026, 1, 1, tzinfo=UTC)
_IN_WINDOW = timedelta(hours=6)  # < weak_claim_window_hours (24)
_OUT_WINDOW = timedelta(hours=72)  # > weak_claim_window_hours (24)

# Advisory-scheme divergence rate for pypi, grounded in the Phase-0 measurement:
# 11 GHSA/CVE pairs among 203 shared CVEs on python:3.8-slim.
P_PYPI_ALIAS = 11 / 203
# Debian DLA/DSA divergence — no in-repo measurement yet; documented estimate,
# flagged for Phase-3 re-validation.
P_DEB_ALIAS = 0.05
# Vendor-native-only advisory (no CVE/GHSA at all) -> unfingerprintable (M10).
P_NO_ADVISORY = 0.02

_K = IdentityClaimKind
_OCSF_VULN = 2002
_OCSF_DETECTION = 2004

# Per-source identifier drift (the brief's source->kind table). Overlap across
# sources is deliberate: it is what gives asset resolution real bridges to find.
_DRIFT: dict[str, dict[str, list[IdentityClaimKind]]] = {
    "container": {
        "trivy": [_K.CONTAINER_IMAGE_DIGEST],
        "grype": [_K.CONTAINER_IMAGE_DIGEST],
    },
    "host": {
        "trivy": [_K.AWS_INSTANCE_ID, _K.HOSTNAME],
        "grype": [_K.AWS_INSTANCE_ID, _K.HOSTNAME],
        "cloud_posture": [_K.AWS_INSTANCE_ID, _K.AWS_ARN, _K.PRIVATE_IP],
        "edr": [_K.MAC_ADDRESS, _K.HOSTNAME, _K.PRIVATE_IP],
        "siem": [_K.PRIVATE_IP, _K.HOSTNAME],
    },
}

# Paraphrase bank (M2). Deterministic; no LLM at generation time (P4/brief).
_TITLE_TEMPLATES = [
    "{pkg} {ver}: {vid}",
    "Vulnerability {vid} in {pkg}",
    "{vid} affects {pkg} ({eco})",
    "{pkg} is vulnerable to {vid}",
    "Security advisory {vid} for {pkg} {ver}",
]
# Severity relabel bank (M3): (native label, normalized score, method).
_SEVERITIES = [
    ("CRITICAL", 95, SeverityMethod.NATIVE_MAP),
    ("HIGH", 75, SeverityMethod.NATIVE_MAP),
    ("MEDIUM", 50, SeverityMethod.NATIVE_MAP),
    ("LOW", 25, SeverityMethod.NATIVE_MAP),
]
# Distro version suffixes for version-format divergence (M5).
_VERSION_SUFFIXES = ["-1~deb10u1", "-1ubuntu2.19", "-2+deb12u1", ".dev0", "-r0"]

# Ecosystems whose cross-scanner advisory divergence is CVE<->GHSA (GitHub
# advisories); everything else (deb/rpm/apk...) diverges CVE<->DLA/DSA (distro).
_GHSA_ECOS = {"pypi", "npm", "go", "maven", "gem"}

# Fallback templates so the generator runs standalone (tests, no populated DB).
_FALLBACK_TEMPLATES: list[dict[str, str]] = [
    {"vuln_id": "CVE-2023-0001", "pkg": "urllib3", "eco": "pypi", "ver": "1.26.5"},
    {"vuln_id": "CVE-2023-0002", "pkg": "requests", "eco": "pypi", "ver": "2.28.1"},
    {"vuln_id": "CVE-2023-0003", "pkg": "jinja2", "eco": "pypi", "ver": "3.0.0"},
    {"vuln_id": "CVE-2023-0004", "pkg": "openssl", "eco": "deb", "ver": "1.1.1f"},
    {"vuln_id": "CVE-2023-0005", "pkg": "libc6", "eco": "deb", "ver": "2.31"},
    {"vuln_id": "CVE-2023-0006", "pkg": "curl", "eco": "deb", "ver": "7.68.0"},
]


class GroundTruth(BaseModel):
    """Labels the generator emits alongside the synthetic corpus.

    Pairs are canonicalized (sorted) so ``(a, b)`` and ``(b, a)`` are identical.
    ``duplicate_pairs`` / ``hard_negative_pairs`` drive the pairwise dedup metric;
    ``asset_truth`` and the ``asset_*`` pair sets drive asset-resolution metrics;
    ``root_cause_clusters`` is emitted for Phase 5 and unused now.
    """

    model_config = ConfigDict(extra="forbid")

    duplicate_pairs: set[Pair] = Field(default_factory=set)
    hard_negative_pairs: set[Pair] = Field(default_factory=set)  # dedup: HN1-HN4
    asset_truth: dict[str, str] = Field(default_factory=dict)
    asset_hard_negative_pairs: set[Pair] = Field(default_factory=set)  # HN5, HN6
    asset_positive_pairs: set[Pair] = Field(default_factory=set)  # HN7 controls
    root_cause_clusters: dict[str, list[str]] = Field(default_factory=dict)  # Phase 5
    priority_labels: dict[str, int] = Field(default_factory=dict)  # Phase 6 stub
    mutation_counts: dict[str, int] = Field(default_factory=dict)
    real_finding_ids: set[str] = Field(default_factory=set)

    def hard_negative_fraction(self) -> float:
        """Dedup hard negatives as a fraction of all dedup-labeled pairs."""
        pos = len(self.duplicate_pairs)
        neg = len(self.hard_negative_pairs)
        return neg / (pos + neg) if (pos + neg) else 0.0

    def to_json_dict(self) -> dict[str, Any]:
        """Deterministic, byte-stable serialization (sorted throughout)."""
        return {
            "duplicate_pairs": _dump_pairs(self.duplicate_pairs),
            "hard_negative_pairs": _dump_pairs(self.hard_negative_pairs),
            "asset_truth": dict(sorted(self.asset_truth.items())),
            "asset_hard_negative_pairs": _dump_pairs(self.asset_hard_negative_pairs),
            "asset_positive_pairs": _dump_pairs(self.asset_positive_pairs),
            "root_cause_clusters": {
                k: sorted(v) for k, v in sorted(self.root_cause_clusters.items())
            },
            "priority_labels": dict(sorted(self.priority_labels.items())),
            "mutation_counts": dict(sorted(self.mutation_counts.items())),
            "real_finding_ids": sorted(self.real_finding_ids),
        }

    @classmethod
    def from_json_dict(cls, data: dict[str, Any]) -> GroundTruth:
        return cls(
            duplicate_pairs=_load_pairs(data.get("duplicate_pairs", [])),
            hard_negative_pairs=_load_pairs(data.get("hard_negative_pairs", [])),
            asset_truth=dict(data.get("asset_truth", {})),
            asset_hard_negative_pairs=_load_pairs(data.get("asset_hard_negative_pairs", [])),
            asset_positive_pairs=_load_pairs(data.get("asset_positive_pairs", [])),
            root_cause_clusters=dict(data.get("root_cause_clusters", {})),
            priority_labels=dict(data.get("priority_labels", {})),
            mutation_counts=dict(data.get("mutation_counts", {})),
            real_finding_ids=set(data.get("real_finding_ids", [])),
        )


def _pair(a: str, b: str) -> Pair:
    return (a, b) if a <= b else (b, a)


def _dump_pairs(pairs: set[Pair]) -> list[list[str]]:
    return sorted([list(p) for p in pairs])


def _load_pairs(raw: list[list[str]]) -> set[Pair]:
    return {_pair(p[0], p[1]) for p in raw}


@dataclass
class _SyntheticAsset:
    true_id: str
    asset_type: str  # "container" | "host"
    environment: str
    criticality: int
    internet_facing: bool
    image_digest: str | None = None
    instance_id: str | None = None
    arn: str | None = None
    hostname: str | None = None
    fqdn: str | None = None
    mac: str | None = None
    private_ip: str | None = None
    ami_id: str | None = None
    base_image_digest: str | None = None
    repo: str | None = None
    iac_module: str | None = None

    def value_for(self, kind: IdentityClaimKind) -> str | None:
        return {
            _K.CONTAINER_IMAGE_DIGEST: self.image_digest,
            _K.AWS_INSTANCE_ID: self.instance_id,
            _K.AWS_ARN: self.arn,
            _K.HOSTNAME: self.hostname,
            _K.FQDN: self.fqdn,
            _K.MAC_ADDRESS: self.mac,
            _K.PRIVATE_IP: self.private_ip,
        }.get(kind)


@dataclass
class _Template:
    vuln_id: str
    raw_pkg: str
    raw_eco: str
    version: str


class _Generator:
    """Stateful, fully-seeded builder. All randomness flows through ``self.rng``."""

    def __init__(
        self,
        templates: list[_Template],
        *,
        n_assets: int,
        n_findings: int,
        n_repos: int,
        n_iac_modules: int,
        n_amis: int,
        n_base_images: int,
        duplicate_rate: float,
        hard_negative_rate: float,
        seed: int,
    ) -> None:
        self.rng = random.Random(seed)
        self.templates = templates
        self.cfg: ResolutionConfig = load_resolution_config()
        self.n_assets = n_assets
        self.n_findings = n_findings
        self.n_repos = n_repos
        self.n_iac_modules = n_iac_modules
        self.n_amis = n_amis
        self.n_base_images = n_base_images
        self.duplicate_rate = duplicate_rate
        self.hard_negative_rate = hard_negative_rate

        self.findings: list[Finding] = []
        self.gt = GroundTruth()
        self._counter = 0
        self.base_images = [self._digest(f"base-image-{i}") for i in range(n_base_images)]
        self.amis = [f"ami-{self._hex(f'ami-{i}', 17)}" for i in range(n_amis)]
        self.repos = [f"https://github.com/acme/service-{i}" for i in range(n_repos)]
        self.iac_modules = [f"terraform/modules/mod-{i}" for i in range(n_iac_modules)]

    # ----- primitives --------------------------------------------------------

    def _hex(self, salt: str, n: int) -> str:
        return sha256(salt.encode()).hexdigest()[:n]

    def _digest(self, salt: str) -> str:
        return "sha256:" + sha256(salt.encode()).hexdigest()

    def _nid(self, source: str, tag: str) -> str:
        self._counter += 1
        return f"{source}:{tag}:{self._counter:07d}"

    def _template(self) -> _Template:
        return self.rng.choice(self.templates)

    def _template_eco(self, want_pypi: bool) -> _Template:
        pool = [t for t in self.templates if (t.raw_eco == "pypi") == want_pypi]
        return self.rng.choice(pool or self.templates)

    def _count(self, key: str, n: int = 1) -> None:
        self.gt.mutation_counts[key] = self.gt.mutation_counts.get(key, 0) + n

    # ----- fleet -------------------------------------------------------------

    def build_fleet(self) -> tuple[list[_SyntheticAsset], list[_SyntheticAsset]]:
        n_hosts = min(80, max(10, self.n_assets // 8))
        n_containers = max(1, self.n_assets - n_hosts)
        envs = ["prod", "staging", "dev"]
        containers: list[_SyntheticAsset] = []
        for i in range(n_containers):
            env = envs[i % len(envs)]
            containers.append(
                _SyntheticAsset(
                    true_id=f"ctr-{i:05d}",
                    asset_type="container",
                    environment=env,
                    criticality=self.rng.randint(1, 5),
                    internet_facing=self.rng.random() < 0.15,
                    image_digest=self._digest(f"container-{i}"),
                    base_image_digest=self.rng.choice(self.base_images),
                    repo=self.rng.choice(self.repos),
                    iac_module=self.rng.choice(self.iac_modules),
                )
            )
        hosts: list[_SyntheticAsset] = []
        for i in range(n_hosts):
            env = envs[i % len(envs)]
            hosts.append(self._make_host(i, env))
        return containers, hosts

    def _make_host(self, i: int, env: str) -> _SyntheticAsset:
        host = f"host-{env}-{i:04d}"
        inst = f"i-{self._hex(f'inst-{i}', 17)}"
        acct = self._hex(f"acct-{i}", 12)
        return _SyntheticAsset(
            true_id=f"host-{i:05d}",
            asset_type="host",
            environment=env,
            criticality=self.rng.randint(1, 5),
            internet_facing=self.rng.random() < 0.15,
            instance_id=inst,
            arn=f"arn:aws:ec2:us-east-1:{acct}:instance/{inst}",
            hostname=host,
            fqdn=f"{host}.corp.example.com",
            mac=":".join(self._hex(f"mac-{i}", 12)[j : j + 2] for j in range(0, 12, 2)),
            private_ip=f"10.{i % 255}.{(i // 255) % 255}.{self.rng.randint(1, 254)}",
            ami_id=self.rng.choice(self.amis),
            iac_module=self.rng.choice(self.iac_modules),
        )

    # ----- finding builders --------------------------------------------------

    def _identity_claims(
        self, asset: _SyntheticAsset, source: str, observed: datetime, *, corrupt: bool = False
    ) -> list[IdentityClaim]:
        claims: list[IdentityClaim] = []
        for kind in _DRIFT[asset.asset_type][source]:
            value = asset.value_for(kind)
            if value is None:
                continue
            # Realistic corruption on weak string ids — the resolver normalizes it,
            # so a merge must still succeed across the drift.
            if corrupt and kind is _K.HOSTNAME:
                value = value.upper()
            if corrupt and kind is _K.FQDN:
                value = value + "."
            claims.append(
                IdentityClaim(
                    kind=kind,
                    value=value,
                    strength=self.cfg.strength(kind),
                    observed_at=observed,
                    source=source,
                )
            )
        return claims

    def _provenance(self, asset: _SyntheticAsset) -> list[ProvenanceClaim]:
        claims: list[ProvenanceClaim] = []
        if asset.base_image_digest:
            claims.append(
                ProvenanceClaim(
                    kind=ProvenanceClaimKind.BASE_IMAGE_DIGEST, value=asset.base_image_digest
                )
            )
        if asset.ami_id:
            claims.append(ProvenanceClaim(kind=ProvenanceClaimKind.AMI_ID, value=asset.ami_id))
        if asset.iac_module:
            claims.append(
                ProvenanceClaim(kind=ProvenanceClaimKind.IAC_MODULE, value=asset.iac_module)
            )
        return claims

    def _vuln(
        self,
        asset: _SyntheticAsset,
        source: str,
        *,
        vuln_id: str | None,
        raw_pkg: str,
        raw_eco: str,
        version: str,
        observed: datetime,
        title: str | None = None,
        severity: tuple[str, int, SeverityMethod] | None = None,
        fix_state: FixState = FixState.FIXED,
        fixed_versions: list[str] | None = None,
    ) -> Finding:
        name, eco = canonicalize_package(raw_pkg, raw_eco)
        sev = severity or _SEVERITIES[1]
        nid = self._nid(source, "vuln")
        vt = title or _TITLE_TEMPLATES[0].format(
            pkg=name, ver=version, vid=vuln_id or "N/A", eco=eco
        )
        f = Finding(
            finding_id=compute_finding_id(source, nid),
            source=source,
            source_native_id=nid,
            ocsf_class_uid=_OCSF_VULN,
            finding_type=FindingType.VULNERABILITY,
            title=vt,
            severity_native=sev[0],
            severity_normalized=sev[1],
            severity_method=sev[2],
            vuln_id=vuln_id,
            cve_ids=[vuln_id] if vuln_id and vuln_id.startswith("CVE-") else [],
            package_name=name,
            package_ecosystem=eco,
            installed_version=version,
            fixed_versions=fixed_versions if fixed_versions is not None else [version + ".1"],
            fix_state=fix_state,
            identity_claims=self._identity_claims(asset, source, observed),
            provenance_claims=self._provenance(asset),
            first_seen=observed,
            last_seen=observed,
            raw={"synthetic": True, "asset": asset.true_id},
        )
        self.findings.append(f)
        self.gt.asset_truth[f.finding_id] = asset.true_id
        return f

    def _detection(
        self, asset: _SyntheticAsset, source: str, observed: datetime, *, corrupt: bool = False
    ) -> Finding:
        nid = self._nid(source, "alert")
        f = Finding(
            finding_id=compute_finding_id(source, nid),
            source=source,
            source_native_id=nid,
            ocsf_class_uid=_OCSF_DETECTION,
            finding_type=FindingType.DETECTION,
            title=f"{source} alert on {asset.true_id}",
            severity_normalized=50,
            severity_method=SeverityMethod.NATIVE_MAP,
            identity_claims=self._identity_claims(asset, source, observed, corrupt=corrupt),
            first_seen=observed,
            last_seen=observed,
            raw={"synthetic": True, "asset": asset.true_id},
        )
        self.findings.append(f)
        self.gt.asset_truth[f.finding_id] = asset.true_id
        return f

    # ----- mutations (duplicates) -------------------------------------------

    def _synthetic_cve(self) -> str:
        return f"CVE-{self.rng.randint(2018, 2026)}-{self.rng.randint(1000, 99999)}"

    def _synthetic_ghsa(self) -> str:
        alphabet = "23456789cfghjmpqrvwx"
        parts = ["".join(self.rng.choice(alphabet) for _ in range(n)) for n in (4, 4, 4)]
        return "GHSA-" + "-".join(parts)

    def _synthetic_debian_advisory(self) -> str:
        scheme = self.rng.choice(["DLA", "DSA"])
        return f"{scheme}-{self.rng.randint(1000, 5999)}-1"

    def _advisory_scenario(self, tmpl: _Template, eco: str) -> tuple[str, str | None, str | None]:
        """Decide a duplicate pair's advisory relationship — a data-grounded INPUT.

        Returns ``(scenario, base_vuln_id, variant_vuln_id)``. ``catch`` merges under
        Tier 2; ``alias`` / ``no_advisory`` miss. For ``alias`` the base side is
        forced to a CVE so the pair is a clean CVE↔GHSA (GitHub-advisory ecosystems)
        or CVE↔DLA/DSA (distro) divergence, regardless of the template's own scheme.
        """
        alias_p = P_PYPI_ALIAS if eco in _GHSA_ECOS else P_DEB_ALIAS
        roll = self.rng.random()
        if roll < P_NO_ADVISORY:
            self._count("M10_no_advisory")
            return "no_advisory", tmpl.vuln_id, None
        if roll < P_NO_ADVISORY + alias_p:
            cve = tmpl.vuln_id if (tmpl.vuln_id or "").startswith("CVE-") else self._synthetic_cve()
            if eco in _GHSA_ECOS:
                self._count("M8_cve_ghsa_alias")
                return "alias", cve, self._synthetic_ghsa()
            self._count("M9_advisory_scheme")
            return "alias", cve, self._synthetic_debian_advisory()
        return "catch", tmpl.vuln_id, tmpl.vuln_id

    def _emit_duplicate(self, asset: _SyntheticAsset) -> None:
        """Base (trivy) + a duplicate variant (grype) with 1-4 mutations.

        The variant is a TRUE duplicate; whether Tier 2 catches it depends only on
        whether a mutation perturbs a key field (vuln_id / ecosystem / package).
        """
        tmpl = self._template()
        eco = canonicalize_package(tmpl.raw_pkg, tmpl.raw_eco)[1]
        scenario, base_vuln, variant_vuln = self._advisory_scenario(tmpl, eco)
        base = self._vuln(
            asset,
            "trivy",
            vuln_id=base_vuln,
            raw_pkg=tmpl.raw_pkg,
            raw_eco=tmpl.raw_eco,
            version=tmpl.version,
            observed=_BASE_TIME,
            severity=_SEVERITIES[1],
        )

        # variant fields start equal to base, then CATCH mutations perturb non-key ones
        v_pkg = tmpl.raw_pkg
        v_ver = tmpl.version
        v_title: str | None = None
        v_sev = _SEVERITIES[1]
        v_observed = _BASE_TIME
        v_fix = FixState.FIXED
        v_fixed: list[str] | None = None
        if scenario == "catch":
            for mut in self._sample_catch_mutations():
                if mut == "M2_title":
                    name, ce = canonicalize_package(v_pkg, tmpl.raw_eco)
                    v_title = self.rng.choice(_TITLE_TEMPLATES).format(
                        pkg=name, ver=v_ver, vid=variant_vuln, eco=ce
                    )
                elif mut == "M3_severity":
                    v_sev = self.rng.choice(_SEVERITIES)
                elif mut == "M4_timestamp":
                    v_observed = _BASE_TIME + timedelta(minutes=self.rng.randint(1, 600))
                elif mut == "M5_version_format":
                    v_ver = tmpl.version + self.rng.choice(_VERSION_SUFFIXES)
                elif mut == "M6_package_case":
                    v_pkg = tmpl.raw_pkg.upper() if eco == "pypi" else tmpl.raw_pkg.capitalize()
                elif mut == "M7_fix_state":
                    v_fix = FixState.NOT_FIXED
                    v_fixed = []
                self._count(mut)

        variant = self._vuln(
            asset,
            "grype",
            vuln_id=variant_vuln,
            raw_pkg=v_pkg,
            raw_eco=tmpl.raw_eco,
            version=v_ver,
            observed=v_observed,
            title=v_title,
            severity=v_sev,
            fix_state=v_fix,
            fixed_versions=v_fixed,
        )
        self.gt.duplicate_pairs.add(_pair(base.finding_id, variant.finding_id))

    def _sample_catch_mutations(self) -> list[str]:
        catch = [
            "M2_title",
            "M3_severity",
            "M4_timestamp",
            "M5_version_format",
            "M6_package_case",
            "M7_fix_state",
        ]
        k = self.rng.randint(1, 4)
        return self.rng.sample(catch, k)

    # ----- hard negatives (dedup: HN1-HN4) ----------------------------------

    def _emit_hard_negative(self, containers: list[_SyntheticAsset]) -> None:
        kinds = ["HN2_sibling_binary", "HN3_diff_eco", "HN4_diff_cve"]
        if len(containers) >= 2:
            kinds.append("HN1_diff_asset")
        kind = self.rng.choice(kinds)
        tmpl = self._template()
        a = self.rng.choice(containers)
        obs = _BASE_TIME
        if kind == "HN1_diff_asset":
            b = self.rng.choice(containers)
            while b.true_id == a.true_id:
                b = self.rng.choice(containers)
            left = self._vuln(
                a,
                "trivy",
                vuln_id=tmpl.vuln_id,
                raw_pkg=tmpl.raw_pkg,
                raw_eco=tmpl.raw_eco,
                version=tmpl.version,
                observed=obs,
            )
            right = self._vuln(
                b,
                "grype",
                vuln_id=tmpl.vuln_id,
                raw_pkg=tmpl.raw_pkg,
                raw_eco=tmpl.raw_eco,
                version=tmpl.version,
                observed=obs,
            )
        elif kind == "HN2_sibling_binary":
            deb = self._template_eco(want_pypi=False)
            left = self._vuln(
                a,
                "trivy",
                vuln_id=deb.vuln_id,
                raw_pkg="openssl",
                raw_eco="deb",
                version=deb.version,
                observed=obs,
            )
            right = self._vuln(
                a,
                "grype",
                vuln_id=deb.vuln_id,
                raw_pkg="libssl1.1",
                raw_eco="deb",
                version=deb.version,
                observed=obs,
            )
        elif kind == "HN3_diff_eco":
            left = self._vuln(
                a,
                "trivy",
                vuln_id=tmpl.vuln_id,
                raw_pkg="jinja2",
                raw_eco="pypi",
                version=tmpl.version,
                observed=obs,
            )
            right = self._vuln(
                a,
                "grype",
                vuln_id=tmpl.vuln_id,
                raw_pkg="jinja2",
                raw_eco="deb",
                version=tmpl.version,
                observed=obs,
            )
        else:  # HN4_diff_cve: same package+asset, DIFFERENT CVE -> distinct issues
            other = self._template()
            while other.vuln_id == tmpl.vuln_id:
                other = self._template()
            left = self._vuln(
                a,
                "trivy",
                vuln_id=tmpl.vuln_id,
                raw_pkg=tmpl.raw_pkg,
                raw_eco=tmpl.raw_eco,
                version=tmpl.version,
                observed=obs,
            )
            right = self._vuln(
                a,
                "grype",
                vuln_id=other.vuln_id,
                raw_pkg=tmpl.raw_pkg,
                raw_eco=tmpl.raw_eco,
                version=tmpl.version,
                observed=obs,
            )
        self.gt.hard_negative_pairs.add(_pair(left.finding_id, right.finding_id))
        self._count(kind)

    # ----- asset-resolution population (drift + HN5/HN6/HN7) -----------------

    def emit_resolution_population(self, hosts: list[_SyntheticAsset]) -> None:
        # Full identifier drift: five sources per host, overlapping so bridges exist.
        for h in hosts:
            self._vuln(
                h,
                "trivy",
                vuln_id=self._template().vuln_id,
                raw_pkg="libc6",
                raw_eco="deb",
                version="2.31",
                observed=_BASE_TIME,
            )
            self._detection(h, "cloud_posture", _BASE_TIME + _IN_WINDOW)
            self._detection(h, "edr", _BASE_TIME + _IN_WINDOW, corrupt=True)
            self._detection(h, "siem", _BASE_TIME + _IN_WINDOW)

        n_scenario = 40
        for i in range(n_scenario):
            self._emit_hn5_time_window(i)
            self._emit_hn6_polluted_hostname(i)
            self._emit_hn7_positive_control(i)

    def _emit_hn5_time_window(self, i: int) -> None:
        """Two DIFFERENT hosts, same reused private_ip, >24h apart -> must NOT merge.

        Both findings are weak-only (siem carries no STRONG claim), so the ONLY
        thing that could bridge them is the shared private_ip; being outside the
        window makes ``_time_split`` refuse it. That isolates the *time-window*
        guard, distinct from HN6 (pollution) and HN7 (in-window merge)."""
        ip = f"10.99.{i % 255}.{i // 255 + 1}"
        ha = self._make_host(50_000 + i, ["prod", "staging", "dev"][i % 3])
        hb = self._make_host(60_000 + i, ["prod", "staging", "dev"][i % 3])
        ha = _SyntheticAsset(**{**ha.__dict__, "true_id": f"hn5a-host-{i:04d}", "private_ip": ip})
        hb = _SyntheticAsset(**{**hb.__dict__, "true_id": f"hn5b-host-{i:04d}", "private_ip": ip})
        # siem + edr, same ip: within the window this would (by design) merge, as in
        # HN7 — so being OUTSIDE the window is the sole reason they stay apart.
        a = self._detection(ha, "siem", _BASE_TIME)
        b = self._detection(hb, "edr", _BASE_TIME + _OUT_WINDOW)
        self.gt.asset_hard_negative_pairs.add(_pair(a.finding_id, b.finding_id))
        self._count("HN5_time_window")

    def _emit_hn6_polluted_hostname(self, i: int) -> None:
        """Two DIFFERENT hosts (distinct STRONG aws_instance_id) sharing one WEAK
        hostname within the window -> the weak bridge is refused as an ambiguous
        (polluted) weak claim."""
        shared = f"shared-name-{i:04d}"
        ha = self._make_host(20_000 + i, "prod")
        hb = self._make_host(30_000 + i, "staging")
        ha = _SyntheticAsset(**{**ha.__dict__, "true_id": f"hn6a-host-{i:04d}", "hostname": shared})
        hb = _SyntheticAsset(**{**hb.__dict__, "true_id": f"hn6b-host-{i:04d}", "hostname": shared})
        # trivy carries the strong instance_id + the shared weak hostname
        a = self._vuln(
            ha,
            "trivy",
            vuln_id="CVE-2023-9001",
            raw_pkg="libc6",
            raw_eco="deb",
            version="2.31",
            observed=_BASE_TIME,
        )
        b = self._vuln(
            hb,
            "grype",
            vuln_id="CVE-2023-9001",
            raw_pkg="libc6",
            raw_eco="deb",
            version="2.31",
            observed=_BASE_TIME + _IN_WINDOW,
        )
        self.gt.asset_hard_negative_pairs.add(_pair(a.finding_id, b.finding_id))
        self._count("HN6_polluted_hostname")

    def _emit_hn7_positive_control(self, i: int) -> None:
        """ONE host observed by two sources sharing its private_ip within the
        window -> the corroborated weak bridge SHOULD merge them (positive control)."""
        env = ["prod", "staging", "dev"][i % 3]
        h = self._make_host(40_000 + i, env)
        h = _SyntheticAsset(
            **{**h.__dict__, "true_id": f"hn7-host-{i:04d}", "instance_id": None, "arn": None}
        )
        a = self._detection(h, "siem", _BASE_TIME)
        b = self._detection(h, "edr", _BASE_TIME + _IN_WINDOW)
        self.gt.asset_positive_pairs.add(_pair(a.finding_id, b.finding_id))
        self._count("HN7_positive_control")

    # ----- orchestration -----------------------------------------------------

    def run(self) -> None:
        containers, hosts = self.build_fleet()
        n_dup = int(self.n_findings * self.duplicate_rate / 2)
        n_hn = int(self.n_findings * self.hard_negative_rate / 2)
        n_singles = max(0, self.n_findings - 2 * (n_dup + n_hn))

        for _ in range(n_dup):
            self._emit_duplicate(self.rng.choice(containers))
        for _ in range(n_hn):
            self._emit_hard_negative(containers)
        for _ in range(n_singles):
            tmpl = self._template()
            self._vuln(
                self.rng.choice(containers),
                self.rng.choice(["trivy", "grype"]),
                vuln_id=tmpl.vuln_id,
                raw_pkg=tmpl.raw_pkg,
                raw_eco=tmpl.raw_eco,
                version=tmpl.version,
                observed=_BASE_TIME,
            )
        self.emit_resolution_population(hosts)
        self._build_root_cause_clusters(containers, hosts)

    def _build_root_cause_clusters(
        self, containers: list[_SyntheticAsset], hosts: list[_SyntheticAsset]
    ) -> None:
        by_true = {a.true_id: a for a in [*containers, *hosts]}
        clusters: dict[str, list[str]] = {}
        for fid, true_asset in self.gt.asset_truth.items():
            asset = by_true.get(true_asset)
            if asset is None:
                continue
            for cause in (
                f"base_image:{asset.base_image_digest}" if asset.base_image_digest else None,
                f"ami:{asset.ami_id}" if asset.ami_id else None,
            ):
                if cause:
                    clusters.setdefault(cause, []).append(fid)
        self.gt.root_cause_clusters = clusters


def _templates_from_real(real_findings: list[Finding]) -> list[_Template]:
    out: list[_Template] = []
    for f in real_findings:
        if (
            f.finding_type is FindingType.VULNERABILITY
            and f.vuln_id
            and f.package_name
            and f.package_ecosystem
        ):
            out.append(
                _Template(
                    vuln_id=f.vuln_id,
                    raw_pkg=f.package_name,
                    raw_eco=f.package_ecosystem,
                    version=f.installed_version or "0",
                )
            )
    return out


def generate(
    real_findings: list[Finding] | None = None,
    *,
    n_assets: int = 500,
    n_findings: int = 20000,
    n_repos: int = 40,
    n_iac_modules: int = 20,
    n_amis: int = 8,
    n_base_images: int = 6,
    duplicate_rate: float = 0.35,
    hard_negative_rate: float = 0.15,
    seed: int = 42,
) -> tuple[list[Finding], GroundTruth]:
    """Generate a labeled synthetic corpus. Deterministic in ``seed``.

    Real Trivy/Grype findings (if provided) are used as templates AND kept in the
    returned corpus (Trap: synthetic never replaces real). When absent, a small
    built-in template bank is used so the generator runs standalone.
    """
    # Sort real findings first: they seed the template list, and rng.choice over
    # that list must be order-independent for byte-identical reproducibility.
    real = sorted(real_findings or [], key=lambda f: f.finding_id)
    templates = _templates_from_real(real) or [
        _Template(t["vuln_id"], t["pkg"], t["eco"], t["ver"]) for t in _FALLBACK_TEMPLATES
    ]
    gen = _Generator(
        templates,
        n_assets=n_assets,
        n_findings=n_findings,
        n_repos=n_repos,
        n_iac_modules=n_iac_modules,
        n_amis=n_amis,
        n_base_images=n_base_images,
        duplicate_rate=duplicate_rate,
        hard_negative_rate=hard_negative_rate,
        seed=seed,
    )
    gen.run()

    # Keep real findings in the corpus; record their asset truth from the digest.
    for f in real:
        gen.gt.real_finding_ids.add(f.finding_id)
        gen.gt.asset_truth.setdefault(f.finding_id, _real_asset_truth(f))
    corpus = [*real, *gen.findings]
    corpus.sort(key=lambda f: f.finding_id)
    return corpus, gen.gt


def _real_asset_truth(f: Finding) -> str:
    for c in f.identity_claims:
        if c.kind is _K.CONTAINER_IMAGE_DIGEST:
            return f"real:{c.value}"
    return f"real:{f.identity_claims[0].value}" if f.identity_claims else "real:unknown"
