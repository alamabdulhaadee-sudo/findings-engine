"""Connector protocol and shared helpers.

Two connectors do not need a plugin framework (Phase 0 trap) — a dict of
instances in the CLI is enough. This module gives them a common shape: read a
parsed payload plus an ``IngestContext`` and return a ``ScanResult`` (the
findings, the per-scan coverage outcome, and any records that could not be
parsed so they can be quarantined rather than dropped silently).
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from fce.models import Finding, ScanOutcome


@dataclass(frozen=True)
class IngestContext:
    """What the invocation knows that the scanner output may not."""

    target: str  # e.g. "python:3.8-slim" (usually the file stem)
    scanned_at: datetime
    image_digest: str | None = None  # asset hint if the payload lacks a repo digest
    # Phase 3: the repository a SAST/IaC scan ran against. tfsec and Trivy-IaC scan
    # the SAME checkout but report file paths differently (tfsec absolute, Trivy
    # repo-relative), so neither payload alone tells us they are the same asset.
    # This hint (a slug or URL) is the STRONG repo_url identity claim both emit, so
    # their findings resolve to one asset and can corroborate.
    repo_url: str | None = None


@dataclass
class ScanResult:
    findings: list[Finding]
    outcome: ScanOutcome
    quarantined: list[tuple[dict[str, Any], str]] = field(default_factory=list)


@runtime_checkable
class Connector(Protocol):
    source_name: str

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult: ...


# ----- shared helpers --------------------------------------------------------


def extract_image_digest(repo_digests: Iterable[str] | None) -> str | None:
    """Pull the ``sha256:...`` content digest out of repo-digest strings.

    Trivy emits ``python@sha256:...`` and Grype ``index.docker.io/library/python@
    sha256:...`` — different repo prefixes, identical digest after ``@``. Returning
    just the digest is what lets both scanners' findings claim the SAME asset.
    """
    if not repo_digests:
        return None
    for entry in repo_digests:
        if not entry:
            continue
        _, _, digest = entry.partition("@")
        digest = (digest or entry).strip().lower()
        if digest.startswith("sha256:"):
            return digest
    return None


def parse_timestamp(value: str | None, *, default: datetime | None = None) -> datetime:
    """Parse an ISO timestamp from a payload; fall back to ``default`` or now(UTC)."""
    if value:
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    return default or datetime.now(UTC)


def ecosystem_from_purl(purl: str | None) -> str | None:
    """``pkg:deb/debian/apt@2.6.1`` -> ``deb``. Returns None if not a PURL."""
    if not purl or not purl.startswith("pkg:"):
        return None
    return purl[len("pkg:") :].split("/", 1)[0].split("@", 1)[0] or None


# ----- repo / source-path helpers (Phase 3 SAST + IaC) -----------------------

# ``.../targets/<repo>/<rel>`` — the layout scripts/fetch_targets.sh clones into.
# Matching it lets a scan whose paths carry the checkout prefix (Semgrep, Bandit,
# tfsec absolute) recover both the repo slug AND the repo-relative file path with
# no external hint, while Trivy-IaC (already repo-relative) relies on the hint.
_TARGETS_RE = re.compile(r"^(?:.*/)?targets/(?P<repo>[^/]+)/(?P<rel>.+)$")


def repo_slug(repo_url: str | None) -> str | None:
    """Last path segment of a repo URL/slug, ``.git`` stripped, lowercased.

    ``https://github.com/we45/Vulnerable-Flask-App.git`` -> ``vulnerable-flask-app``.
    The slug is the asset-identity value, so tfsec and Trivy-IaC scanning one repo
    must produce the same slug to merge.
    """
    if not repo_url:
        return None
    tail = repo_url.strip().rstrip("/").rsplit("/", 1)[-1].lower()
    if tail.endswith(".git"):
        tail = tail[:-4]
    return tail or None


def split_repo_path(raw_path: str | None, *, repo_url: str | None = None) -> tuple[str | None, str]:
    """Return ``(repo_identity, repo_relative_path)`` for a scanned file.

    The repo identity comes from ``repo_url`` when given (authoritative — this is how
    Trivy-IaC, whose paths are already repo-relative, joins tfsec on one asset);
    otherwise it is inferred from a ``targets/<repo>/`` checkout prefix. The path is
    always reduced to repo-relative and forward-slashed so two tools reporting the
    same file under different prefixes agree.
    """
    p = (raw_path or "").replace("\\", "/").strip()
    match = _TARGETS_RE.match(p)
    if match:
        return (repo_slug(repo_url) or match.group("repo").lower(), match.group("rel").lstrip("/"))
    return repo_slug(repo_url), p.lstrip("/")


def read_source_lines(raw_path: str | None) -> Sequence[str] | None:
    """Best-effort read of a scanned source file's lines, or ``None`` if unavailable.

    Reconstructing the bracket-balanced statement (``normalize.snippet``) from the
    real file gives the highest-fidelity, tool-agnostic ``snippet_hash`` — the same
    text for Bandit's one-line window and Semgrep's multi-line region. Absent the
    file (replay on another machine, committed fixtures), the connector falls back
    to the snippet the scanner embedded. Never raises: a missing file is a fallback,
    not an ingest failure.
    """
    if not raw_path:
        return None
    try:
        return Path(raw_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None
