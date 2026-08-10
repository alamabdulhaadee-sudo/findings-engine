"""Path normalization (Phase 0). Exercised by SAST connectors in Phase 3."""

from fce.normalize.paths import normalize_path


def test_none_and_empty() -> None:
    assert normalize_path(None) is None
    assert normalize_path("") is None


def test_strips_ci_workspace_prefixes() -> None:
    assert normalize_path("/github/workspace/src/app.py") == "src/app.py"
    assert normalize_path("/workspace/pkg/mod.go") == "pkg/mod.go"
    assert normalize_path("/src/main.py") == "main.py"


def test_backslashes_and_dot_slash() -> None:
    assert normalize_path("app\\models\\x.py") == "app/models/x.py"
    assert normalize_path("./foo/bar.py") == "foo/bar.py"


def test_explicit_repo_root() -> None:
    assert normalize_path("/build/ci/repo/main.py", repo_root="/build/ci/repo") == "main.py"
