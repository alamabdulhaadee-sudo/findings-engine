"""Shared SARIF 2.1.0 parser (Phase 3).

Semgrep, Trivy-IaC, CodeQL and several other tools all emit SARIF, so one parser
serves many connectors. This module does *only* the format flattening — resolving
each result's rule metadata, location and region into a neutral ``SarifResult`` —
and leaves finding-type semantics (SAST vs misconfiguration), identity claims and
snippet hashing to the per-tool connector.

Robustness matters more than completeness here: SARIF is sprawling and tools fill
different subsets. Every field is optional-safe; a result missing a location still
parses (with ``uri=None``) rather than dropping, so the connector can quarantine
it deliberately instead of losing it silently.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SarifRegion:
    """A source region within an artifact (1-indexed lines, as SARIF specifies)."""

    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None
    snippet: str | None


@dataclass(frozen=True)
class SarifResult:
    rule_id: str | None
    level: str | None  # error | warning | note | none (result, else rule default)
    message: str
    uri: str | None  # artifact path (tool-relative; the connector makes it repo-relative)
    region: SarifRegion | None
    tags: tuple[str, ...]  # rule.properties.tags — Semgrep stashes CWE/OWASP here
    security_severity: str | None  # rule.properties["security-severity"], CVSS-like 0-10
    short_description: str | None
    raw: dict[str, Any]  # the original result object, retained for Finding.raw


@dataclass(frozen=True)
class SarifRun:
    tool_name: str
    results: list[SarifResult]


def _region(physical: dict[str, Any]) -> SarifRegion | None:
    region = physical.get("region")
    if not isinstance(region, dict):
        return None
    snippet = (region.get("snippet") or {}).get("text")
    return SarifRegion(
        start_line=region.get("startLine"),
        end_line=region.get("endLine"),
        start_column=region.get("startColumn"),
        end_column=region.get("endColumn"),
        snippet=snippet,
    )


def _first_location(result: dict[str, Any]) -> tuple[str | None, SarifRegion | None]:
    for loc in result.get("locations") or []:
        physical = (loc or {}).get("physicalLocation") or {}
        uri = (physical.get("artifactLocation") or {}).get("uri")
        if uri is not None or physical.get("region"):
            return uri, _region(physical)
    return None, None


def _rule_index(driver: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    rules = [r for r in (driver.get("rules") or []) if isinstance(r, dict)]
    by_id = {str(r.get("id")): r for r in rules if r.get("id") is not None}
    return rules, by_id


def _resolve_rule(
    result: dict[str, Any], rules: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Find the rule a result references, by ``ruleIndex`` then ``ruleId``."""
    idx = result.get("ruleIndex")
    if isinstance(idx, int) and 0 <= idx < len(rules):
        return rules[idx]
    rid = result.get("ruleId")
    return by_id.get(str(rid), {}) if rid is not None else {}


def parse_sarif(payload: dict[str, Any]) -> list[SarifRun]:
    """Flatten a SARIF log into runs of neutral ``SarifResult`` records."""
    runs: list[SarifRun] = []
    for run in payload.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or "sarif")
        rules, by_id = _rule_index(driver)

        results: list[SarifResult] = []
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule = _resolve_rule(result, rules, by_id)
            props = rule.get("properties") or {}
            uri, region = _first_location(result)
            level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
            tags = tuple(str(t) for t in (props.get("tags") or []))
            sec = props.get("security-severity")
            results.append(
                SarifResult(
                    rule_id=None if result.get("ruleId") is None else str(result["ruleId"]),
                    level=None if level is None else str(level),
                    message=str((result.get("message") or {}).get("text") or ""),
                    uri=uri,
                    region=region,
                    tags=tags,
                    security_severity=None if sec is None else str(sec),
                    short_description=(rule.get("shortDescription") or {}).get("text"),
                    raw=result,
                )
            )
        runs.append(SarifRun(tool_name=tool_name, results=results))
    return runs
