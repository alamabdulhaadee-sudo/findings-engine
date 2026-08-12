"""Connector protocol and shared helpers.

Two connectors do not need a plugin framework (Phase 0 trap) — a dict of
instances in the CLI is enough. This module gives them a common shape: read a
parsed payload plus an ``IngestContext`` and return a ``ScanResult`` (the
findings, the per-scan coverage outcome, and any records that could not be
parsed so they can be quarantined rather than dropped silently).
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from fce.models import Finding, ScanOutcome


@dataclass(frozen=True)
class IngestContext:
    """What the invocation knows that the scanner output may not."""

    target: str  # e.g. "python:3.8-slim" (usually the file stem)
    scanned_at: datetime
    image_digest: str | None = None  # asset hint if the payload lacks a repo digest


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
