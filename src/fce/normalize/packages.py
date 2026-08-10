"""Package name canonicalization — the highest-leverage function in Phase 0.

It decides when two findings concern the same package, which caps dedup recall.

MEASURED (docs/normalization-notes.md): across 166 unambiguous 1:1 (CVE, version)
groups on two Debian releases, Trivy and Grype agree on the binary package name
with ZERO aliases needed. The apparent ``openssl -> libssl3`` aliases were
*symmetric* cross-product artifacts — both tools report both sibling binaries,
which are genuinely distinct packages built from one source. Aliasing them would
be a false merge that deletes a real finding (principle P5).

Therefore canonicalization case-folds and applies ecosystem-specific structural
rules, but performs NO source-package collapsing. Grouping ``openssl`` and
``libssl3`` under one fix belongs in Phase 5 (issues -> remediation action), not
here (findings -> issue).

Transforms marked ``(unmeasured)`` are required by the spec but not yet exercised
by real data (Phase 0 images are Debian-only). They are covered by unit tests and
revisited in Phase 3; they are not asserted correct against real scanner output.
"""

from functools import lru_cache
from pathlib import Path
from re import sub

import yaml

# repo_root/config/package_aliases.yaml  (this file is repo_root/src/fce/normalize/)
_ALIASES_PATH = Path(__file__).resolve().parents[3] / "config" / "package_aliases.yaml"

# Scanner-native ecosystem strings -> canonical ecosystem. Trivy names the distro
# (``debian``), Grype names the packaging format (``deb``); both must converge.
# 'deb' family is measured; the rest are (unmeasured).
_ECOSYSTEM_ALIASES: dict[str, str] = {
    "deb": "deb",
    "debian": "deb",
    "ubuntu": "deb",  # (unmeasured) dpkg format, same as debian
    "apk": "apk",
    "alpine": "apk",  # (unmeasured)
    "rpm": "rpm",  # (unmeasured)
    "redhat": "rpm",  # (unmeasured)
    "pypi": "pypi",
    "python": "pypi",
    "python-pkg": "pypi",
    "npm": "npm",
    "node-pkg": "npm",
    "go": "go",
    "gomod": "go",
    "go-module": "go",
    "golang": "go",
    "maven": "maven",
    "jar": "maven",
    "java-archive": "maven",
    "gem": "gem",
    "binary": "binary",  # Grype's generic binary type (e.g. the interpreter itself)
}


def _normalize_ecosystem(ecosystem: str | None) -> str:
    if not ecosystem:
        return "unknown"
    key = ecosystem.strip().lower()
    # Unrecognized-but-present ecosystems pass through lowercased (more debuggable
    # than collapsing to "unknown"); only None/empty becomes "unknown".
    return _ECOSYSTEM_ALIASES.get(key, key)


def _normalize_name(name: str, ecosystem: str) -> str:
    n = name.strip()
    if ecosystem == "pypi":
        # PEP 503: lowercase and collapse runs of -, _, . to a single -. (unmeasured)
        return sub(r"[-_.]+", "-", n).lower().strip("-")
    if ecosystem == "npm":
        # npm names are lowercase; a scoped @scope/pkg is preserved intact. (unmeasured)
        return n.lower()
    if ecosystem == "maven":
        # groupId:artifactId, colon preserved. (unmeasured)
        return n.lower()
    if ecosystem == "go":
        # Go module paths are case-sensitive; do NOT case-fold. (unmeasured)
        return n
    # deb / rpm / apk / binary / unknown: case-fold + strip only, NO source
    # aliasing. (deb measured clean across 166 groups; others unmeasured)
    return n.lower()


@lru_cache(maxsize=1)
def _load_aliases() -> dict[str, dict[str, str]]:
    """Load config/package_aliases.yaml once. Empty tables (the deb/rpm default) are a no-op."""
    if not _ALIASES_PATH.exists():
        return {}
    with _ALIASES_PATH.open(encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    table: dict[str, dict[str, str]] = {}
    for eco, mapping in raw.items():
        if not mapping:
            continue
        table[str(eco).lower()] = {str(k).lower(): str(v) for k, v in mapping.items()}
    return table


def canonicalize_package(
    name: str,
    ecosystem: str | None,
    *,
    aliases: dict[str, dict[str, str]] | None = None,
) -> tuple[str, str]:
    """Return ``(canonical_name, canonical_ecosystem)``. Pure; must not over-merge.

    ``aliases`` may be injected for testing; by default the (empty for deb/rpm)
    table in config/package_aliases.yaml is used. The alias override is applied
    AFTER structural normalization, so keys are the already-normalized names.
    """
    eco = _normalize_ecosystem(ecosystem)
    canon = _normalize_name(name or "", eco)
    table = _load_aliases() if aliases is None else aliases
    canon = table.get(eco, {}).get(canon, canon)
    return canon, eco
