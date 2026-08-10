#!/usr/bin/env python3
"""Scaffold config/controls_map.yaml from actual scanner output.

Extracts every distinct (tool, rule_id, title) triple from IaC/posture scans so
you can group them by what they actually check. Phase 3.

Usage:  python scripts/extract_rule_ids.py data/raw > /tmp/rules.txt
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

EXTRACTORS = {
    "checkov": lambda d: [
        (c.get("check_id"), c.get("check_name"))
        for k in ("failed_checks", "passed_checks")
        for c in (d.get("results", {}).get(k) or [])
    ],
    "tfsec": lambda d: [(r.get("rule_id"), r.get("description")) for r in (d.get("results") or [])],
    "trivy-iac": lambda d: [
        (m.get("AVDID") or m.get("ID"), m.get("Title"))
        for res in (d.get("Results") or [])
        for m in (res.get("Misconfigurations") or [])
    ],
}


def main(root: str) -> None:
    seen: set[tuple[str, str, str]] = set()
    for tool, extract in EXTRACTORS.items():
        for path in Path(root, tool).glob("*.json") if Path(root, tool).is_dir() else []:
            try:
                data = json.loads(path.read_text())
            except (json.JSONDecodeError, OSError) as exc:
                print(f"# skip {path}: {exc}", file=sys.stderr)
                continue
            for rule_id, title in extract(data):
                if rule_id:
                    seen.add((tool, str(rule_id), str(title or "")))

    print(f"# {len(seen)} distinct rules across {len(EXTRACTORS)} tools")
    print("# Group these by what they ACTUALLY CHECK, then add to controls_map.yaml\n")
    for tool, rule_id, title in sorted(seen):
        print(f"{tool:12} {rule_id:32} {title}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/raw")
