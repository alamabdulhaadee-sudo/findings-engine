"""The Tier 2 vulnerability fingerprint — the deterministic dedup key.

Keys on ``(asset_id, cve_id, ecosystem, package_canonical)``, NEVER on cve_id
alone. A single CVE appears once per affected package per image (Trivy averaged
1.76 rows per CVE), so keying on cve alone wrongly collapses distinct findings.
``openssl`` and ``libssl3`` under one CVE are two real findings and must produce
two issues — this key guarantees that.

Consumed by dedupe/tier2_fingerprint (Phase 1); defined here in Phase 0 to lock
the key shape and back its regression test. See docs/normalization-notes.md.
"""

from hashlib import sha256


def vuln_fingerprint(
    asset_id: str,
    cve_id: str,
    ecosystem: str,
    package_canonical: str,
) -> str:
    """Return a stable hex digest of the Tier 2 vulnerability key.

    Callers pass already-canonical values (``ecosystem`` and ``package_canonical``
    from ``canonicalize_package``). Version is deliberately excluded: distro
    suffixes diverge across images and including it guarantees missed merges.
    """
    key = "|".join((asset_id, cve_id, ecosystem, package_canonical))
    return sha256(key.encode("utf-8")).hexdigest()
