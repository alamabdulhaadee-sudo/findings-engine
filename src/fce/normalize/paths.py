"""File path normalization for SAST dedup: repo-relative, forward slashes, no './'.

Not exercised by the Trivy/Grype vulnerability connectors (package findings key on
package, not path); it is here for the SAST connectors added in Phase 3, where two
tools reporting the same file under different absolute prefixes must agree.
"""

# Common CI / build working-directory prefixes to strip so paths become repo-relative.
_BUILD_PREFIXES: tuple[str, ...] = (
    "/github/workspace/",
    "/workspace/",
    "/build/",
    "/src/",
    "/app/",
)


def normalize_path(path: str | None, *, repo_root: str | None = None) -> str | None:
    """Return a repo-relative, forward-slashed path (or None for empty input)."""
    if not path:
        return None
    p = path.replace("\\", "/").strip()
    if repo_root:
        root = repo_root.replace("\\", "/").strip().rstrip("/") + "/"
        if p.startswith(root):
            p = p[len(root) :]
    else:
        for prefix in _BUILD_PREFIXES:
            if p.startswith(prefix):
                p = p[len(prefix) :]
                break
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")
