"""Shared SARIF parser robustness (Phase 3). Malformed subsets parse, never raise."""

from fce.normalize.sarif import parse_sarif


def test_empty_and_missing_sections_parse_to_nothing() -> None:
    assert parse_sarif({}) == []
    assert parse_sarif({"runs": []}) == []
    (run,) = parse_sarif({"runs": [{"tool": {"driver": {"name": "X"}}, "results": []}]})
    assert run.tool_name == "X" and run.results == []


def test_rule_metadata_resolved_by_index_and_id() -> None:
    payload = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep OSS",
                        "rules": [
                            {"id": "r0", "properties": {"tags": ["CWE-79: XSS"]}},
                            {"id": "r1", "properties": {"security-severity": "8.1"}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "r0",
                        "ruleIndex": 0,
                        "message": {"text": "a"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x.py"}}}],
                    },
                    {"ruleId": "r1", "message": {"text": "b"}, "locations": []},
                ],
            }
        ]
    }
    (run,) = parse_sarif(payload)
    r0, r1 = run.results
    assert r0.tags == ("CWE-79: XSS",) and r0.uri == "x.py"
    assert r1.security_severity == "8.1" and r1.uri is None  # no location, still parsed


def test_region_and_snippet_extracted() -> None:
    payload = {
        "runs": [
            {
                "tool": {"driver": {"name": "t", "rules": []}},
                "results": [
                    {
                        "ruleId": "z",
                        "message": {"text": "m"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a/b.py"},
                                    "region": {
                                        "startLine": 3,
                                        "endLine": 5,
                                        "snippet": {"text": "foo(bar)"},
                                    },
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    (run,) = parse_sarif(payload)
    (result,) = run.results
    assert result.region is not None
    assert result.region.start_line == 3 and result.region.end_line == 5
    assert result.region.snippet == "foo(bar)"
