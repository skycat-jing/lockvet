"""Turn findings into terminal text or JSON."""

from __future__ import annotations

import json
from typing import Dict, List

from .model import Finding, Report, severity_rank

SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}


def render_text(report: Report, findings: List[Finding]) -> str:
    lines: List[str] = []
    if not findings:
        lines.append(f"lockvet: no findings in {report.files_scanned} file(s)")
        return "\n".join(lines)

    by_path: Dict[str, List[Finding]] = {}
    for finding in findings:
        by_path.setdefault(finding.path, []).append(finding)

    def worst_of(items: List[Finding]) -> int:
        return -max(severity_rank(f.severity) for f in items)

    for path in sorted(by_path, key=lambda p: (worst_of(by_path[p]), p)):
        lines.append("")
        lines.append(path)
        for finding in by_path[path]:
            tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
            lines.append(f"  {tag:<4} {finding.path}:{finding.line}  {finding.rule}")
            lines.append(f"       {finding.message}")

    high = report.count("high")
    medium = report.count("medium")
    low = report.count("low")
    lines.append("")
    lines.append(
        f"summary: {high} high, {medium} medium, {low} low "
        f"in {report.files_scanned} file(s)"
    )
    return "\n".join(lines)


def render_json(report: Report, findings: List[Finding]) -> str:
    payload = {
        "files_scanned": report.files_scanned,
        "summary": {
            "high": report.count("high"),
            "medium": report.count("medium"),
            "low": report.count("low"),
        },
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def exit_code(report: Report, fail_on: str) -> int:
    ranks = {"low": 1, "medium": 2, "high": 3}
    threshold = ranks.get(fail_on, 3)
    for finding in report.findings:
        if ranks.get(finding.severity, 0) >= threshold:
            return 1
    return 0
