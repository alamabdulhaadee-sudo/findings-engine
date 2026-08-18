"""Semgrep connector: SARIF SAST findings -> Finding + ScanOutcome (Phase 3).

Semgrep and Bandit flag the *same* Python sinks in different vocabulary, so this
connector and ``bandit`` are the cross-tool SAST dedup test. Both must converge on
the same SAST fingerprint ``(repo, file, cwe, snippet_hash)``:

- **repo/file:** ``repo_url`` hint (STRONG identity claim) + repo-relative path.
- **cwe:** Semgrep stashes it in the rule's ``properties.tags`` (``"CWE-95: ..."``).
- **snippet_hash:** the bracket-balanced logical statement (``normalize.snippet``),
  reconstructed from the real source file when present so Semgrep's multi-line
  region and Bandit's one-line window hash identically.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fce.connectors.base import (
    IngestContext,
    ScanResult,
    read_source_lines,
    repo_slug,
    split_repo_path,
)
from fce.models import (
    ClaimStrength,
    Finding,
    FindingType,
    IdentityClaim,
    IdentityClaimKind,
    ScanOutcome,
    ScanStatus,
    compute_finding_id,
)
from fce.normalize.identifiers import extract_cwes
from fce.normalize.sarif import SarifResult, parse_sarif
from fce.normalize.severity import normalize_severity
from fce.normalize.snippet import balanced_statement, snippet_hash

# SARIF result levels -> the native severity labels normalize_severity understands.
_LEVEL_LABEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}

_LANG_BY_EXT = {
    "py": "python",
    "js": "js",
    "jsx": "jsx",
    "ts": "ts",
    "tsx": "tsx",
    "java": "java",
    "go": "go",
    "rb": "ruby",
    "php": "php",
    "c": "c",
    "cc": "cpp",
    "cpp": "cpp",
    "cs": "cs",
}


def _language_for(path: str | None) -> str | None:
    if not path or "." not in path:
        return None
    return _LANG_BY_EXT.get(path.rsplit(".", 1)[-1].lower())


class SemgrepConnector:
    source_name = "semgrep"

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult:
        scanned_at = context.scanned_at
        findings: list[Finding] = []
        quarantined: list[tuple[dict[str, Any], str]] = []
        repo_seen: str | None = None

        for run in parse_sarif(payload):
            for result in run.results:
                try:
                    finding, repo = self._finding(result, context, scanned_at)
                except (KeyError, ValueError, TypeError) as exc:
                    quarantined.append((result.raw, f"semgrep parse error: {exc}"))
                    continue
                findings.append(finding)
                repo_seen = repo_seen or repo

        outcome = ScanOutcome(
            source=self.source_name,
            asset_ref=repo_seen or context.target,
            status=ScanStatus.SCANNED,
            eosl=False,
            os_family=None,
            os_name=None,
            reason=None,
            finding_count=len(findings),
            scanned_at=scanned_at,
            raw={"tool": "semgrep", "target": context.target},
        )
        return ScanResult(findings=findings, outcome=outcome, quarantined=quarantined)

    def _finding(
        self, result: SarifResult, context: IngestContext, scanned_at: datetime
    ) -> tuple[Finding, str]:
        repo, file_path = split_repo_path(result.uri, repo_url=context.repo_url)
        repo_id = (context.repo_url or repo or context.target).strip().lower()
        if not file_path:
            raise ValueError("SARIF result has no artifact location")

        cwe_ids = extract_cwes(*result.tags, result.short_description)
        language = _language_for(file_path)
        start = result.region.start_line if result.region else None
        s_hash = self._snippet_hash(result, file_path, start, language)

        cvss = float(result.security_severity) if result.security_severity else None
        label = _LEVEL_LABEL.get((result.level or "").lower())
        severity_norm, severity_method = normalize_severity(label, cvss)

        # The message is the native_id discriminator: rule+file+line+snippet is not
        # always unique (a rule can fire twice on one line with different messages),
        # and dropping the second at ingest loses a distinct raw finding. Tier 2
        # still collapses genuine duplicates on the fingerprint; identical messages
        # here keep re-ingest idempotent.
        native_id = "|".join(
            [
                repo_id,
                file_path,
                result.rule_id or "",
                str(start or ""),
                s_hash or "",
                result.message,
            ]
        )
        claim = IdentityClaim(
            kind=IdentityClaimKind.REPO_URL,
            value=repo_id,
            strength=ClaimStrength.STRONG,
            observed_at=scanned_at,
            source=self.source_name,
        )
        return (
            Finding(
                finding_id=compute_finding_id(self.source_name, native_id),
                source=self.source_name,
                source_native_id=native_id,
                ocsf_class_uid=2002,
                finding_type=FindingType.SAST,
                title=(result.short_description or result.rule_id or "semgrep finding")[:200],
                description=result.message or None,
                severity_native=result.level,
                severity_normalized=severity_norm,
                severity_method=severity_method,
                cwe_ids=cwe_ids,
                repo=repo_slug(repo_id) or repo_id,
                file_path=file_path,
                line_start=start,
                line_end=result.region.end_line if result.region else None,
                snippet_hash=s_hash,
                rule_id=result.rule_id,
                rule_family=(result.rule_id or "").split(".")[0] or None,
                identity_claims=[claim],
                first_seen=scanned_at,
                last_seen=scanned_at,
                raw=result.raw,
            ),
            repo_id,
        )

    def _snippet_hash(
        self, result: SarifResult, file_path: str, start: int | None, language: str | None
    ) -> str | None:
        """Prefer the real source file (tool-agnostic), else the embedded region."""
        if start is not None:
            lines = read_source_lines(result.uri) or read_source_lines(file_path)
            if lines is not None:
                stmt = balanced_statement(lines, start - 1, language=language)
                if stmt:
                    return snippet_hash(stmt, language=language)
        if result.region and result.region.snippet:
            snippet_lines = result.region.snippet.splitlines()
            stmt = balanced_statement(snippet_lines, 0, language=language)
            return snippet_hash(stmt or result.region.snippet, language=language)
        return None
