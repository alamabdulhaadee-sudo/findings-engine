"""Package canonicalization + vuln fingerprint (Phase 0).

The load-bearing property: canonicalization must NOT over-merge sibling binary
packages. See docs/normalization-notes.md (measured: 0 deb aliases needed).
"""

from fce.normalize.fingerprint import vuln_fingerprint
from fce.normalize.packages import canonicalize_package


def test_sibling_binaries_produce_two_issues() -> None:
    # openssl (CLI) and libssl3 (shared lib) are distinct binaries from one source
    # package; both are genuinely affected by the same CVE. They MUST NOT merge.
    name_a, eco_a = canonicalize_package("openssl", "deb")
    name_b, eco_b = canonicalize_package("libssl3", "deb")
    assert (name_a, eco_a) != (name_b, eco_b)

    fp_a = vuln_fingerprint("asset-1", "CVE-2023-0464", eco_a, name_a)
    fp_b = vuln_fingerprint("asset-1", "CVE-2023-0464", eco_b, name_b)
    # same asset + same CVE, two packages -> two distinct fingerprints -> two issues
    assert fp_a != fp_b


def test_empty_deb_alias_table_does_not_collapse() -> None:
    # With the default (empty) alias table, libssl3 stays libssl3 — no false merge.
    assert canonicalize_package("libssl3", "deb")[0] == "libssl3"
    assert canonicalize_package("openssl-libs", "rpm")[0] == "openssl-libs"


def test_case_folding_deb() -> None:
    assert canonicalize_package("OpenSSL", "deb") == ("openssl", "deb")


def test_ecosystem_aliases() -> None:
    # Trivy names the distro, Grype names the packaging format; both converge.
    assert canonicalize_package("apt", "debian")[1] == "deb"
    assert canonicalize_package("pip", "python-pkg")[1] == "pypi"
    assert canonicalize_package("pip", "python")[1] == "pypi"
    assert canonicalize_package("lodash", "node-pkg")[1] == "npm"
    assert canonicalize_package("x", None) == ("x", "unknown")


def test_fingerprint_agnostic_to_ecosystem_spelling() -> None:
    # A Trivy 'debian' finding and a Grype 'deb' finding for the same package/CVE
    # must land on the same fingerprint.
    n1, e1 = canonicalize_package("apt", "debian")
    n2, e2 = canonicalize_package("apt", "deb")
    assert vuln_fingerprint("a", "CVE-2011-3374", e1, n1) == vuln_fingerprint(
        "a", "CVE-2011-3374", e2, n2
    )


def test_pypi_pep503() -> None:
    canon = ("flask-cors", "pypi")
    assert canonicalize_package("Flask_Cors", "pypi") == canon
    assert canonicalize_package("Flask.Cors", "PyPI") == canon
    assert canonicalize_package("flask--cors", "pypi") == canon


def test_npm_scoped_lowercased() -> None:
    assert canonicalize_package("@Babel/Core", "npm") == ("@babel/core", "npm")


def test_go_module_path_not_case_folded() -> None:
    # Go module paths are case-sensitive; case-folding would corrupt them.
    assert canonicalize_package("github.com/User/Repo", "go") == (
        "github.com/User/Repo",
        "go",
    )


def test_alias_override_mechanism() -> None:
    # The override table works when populated — it is just empty by default.
    injected = {"deb": {"libfoo1": "foo"}}
    assert canonicalize_package("libfoo1", "deb", aliases=injected)[0] == "foo"
    # unrelated names are untouched
    assert canonicalize_package("libbar", "deb", aliases=injected)[0] == "libbar"
