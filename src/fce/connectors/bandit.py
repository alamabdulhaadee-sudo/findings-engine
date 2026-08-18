"""Bandit connector: Python SAST JSON -> Finding + ScanOutcome (Phase 3).

Bandit is Python-only and pairs with ``semgrep`` as the cross-tool SAST dedup test.
It reports a single ``line_number`` and a small ``code`` window; ``semgrep`` reports
a multi-line region. Both are reduced to the **bracket-balanced logical statement**
(``normalize.snippet``) so the same sink hashes identically and the two findings
merge into one issue keyed on ``(repo, file, cwe, snippet_hash)``.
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
from fce.normalize.severity import normalize_severity
from fce.normalize.snippet import balanced_statement, snippet_hash

_LANGUAGE = "python"  # bandit only scans Python


def _parse_code_block(code: str | None) -> tuple[dict[int, str], list[str]]:
    """Bandit's ``code`` is ``"<n> <src>\\n..."``; return ``{lineno: src}`` and the
    ordered source lines (line-number prefixes stripped) for statement reconstruction."""
    numbered: dict[int, str] = {}
    ordered: list[str] = []
    for line in (code or "").splitlines():
        head, _, rest = line.partition(" ")
        if head.isdigit():
            numbered[int(head)] = rest
            ordered.append(rest)
        else:
            ordered.append(line)
    return numbered, ordered


class BanditConnector:
    source_name = "bandit"

    def read(self, payload: dict[str, Any], context: IngestContext) -> ScanResult:
        scanned_at = context.scanned_at
        findings: list[Finding] = []
        quarantined: list[tuple[dict[str, Any], str]] = []
        repo_seen: str | None = None

        for result in payload.get("results") or []:
            try:
                finding, repo = self._finding(result, context, scanned_at)
            except (KeyError, ValueError, TypeError) as exc:
                quarantined.append((result, f"bandit parse error: {exc}"))
                continue
            findings.append(finding)
            repo_seen = repo_seen or repo

        for err in payload.get("errors") or []:
            quarantined.append((err, "bandit scan error"))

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
            raw={"tool": "bandit", "target": context.target},
        )
        return ScanResult(findings=findings, outcome=outcome, quarantined=quarantined)

    def _finding(
        self, result: dict[str, Any], context: IngestContext, scanned_at: datetime
    ) -> tuple[Finding, str]:
        repo, file_path = split_repo_path(result.get("filename"), repo_url=context.repo_url)
        repo_id = (context.repo_url or repo or context.target).strip().lower()
        if not file_path:
            raise ValueError("bandit result has no filename")

        line_number = result.get("line_number")
        cwe_id = ((result.get("issue_cwe") or {}).get("id")) if result.get("issue_cwe") else None
        cwe_ids = [f"CWE-{cwe_id}"] if cwe_id is not None else []
        s_hash = self._snippet_hash(result, file_path, line_number)

        severity_norm, severity_method = normalize_severity(result.get("issue_severity"), None)
        test_id = result.get("test_id")

        # issue_text discriminates two same-rule hits on one line (see semgrep note);
        # identical text keeps re-ingest idempotent.
        native_id = "|".join(
            [
                repo_id,
                file_path,
                str(test_id or ""),
                str(line_number or ""),
                s_hash or "",
                str(result.get("issue_text") or ""),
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
                title=str(result.get("test_name") or test_id or "bandit finding")[:200],
                description=result.get("issue_text"),
                severity_native=result.get("issue_severity"),
                severity_normalized=severity_norm,
                severity_method=severity_method,
                cwe_ids=cwe_ids,
                repo=repo_slug(repo_id) or repo_id,
                file_path=file_path,
                line_start=line_number,
                line_end=(result.get("line_range") or [line_number])[-1],
                snippet_hash=s_hash,
                rule_id=test_id,
                rule_family="bandit",
                identity_claims=[claim],
                first_seen=scanned_at,
                last_seen=scanned_at,
                raw=result,
            ),
            repo_id,
        )

    def _snippet_hash(
        self, result: dict[str, Any], file_path: str, line_number: int | None
    ) -> str | None:
        """Prefer the real source file (converges with Semgrep), else Bandit's
        ``code`` window keyed to ``line_number``."""
        if line_number is not None:
            lines = read_source_lines(result.get("filename")) or read_source_lines(file_path)
            if lines is not None:
                stmt = balanced_statement(lines, line_number - 1, language=_LANGUAGE)
                if stmt:
                    return snippet_hash(stmt, language=_LANGUAGE)
        numbered, ordered = _parse_code_block(result.get("code"))
        if line_number in numbered:
            start = ordered.index(numbered[line_number])
            stmt = balanced_statement(ordered, start, language=_LANGUAGE)
            return snippet_hash(stmt, language=_LANGUAGE)
        if ordered:
            return snippet_hash("\n".join(ordered), language=_LANGUAGE)
        return None
