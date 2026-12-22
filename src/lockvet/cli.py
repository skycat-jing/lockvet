"""Command line entry point for lockvet."""

from __future__ import annotations

import argparse
import glob
import os
import sys
from typing import List

from .model import ParsedFile, Report
from .parser import parse_file
from .report import exit_code, render_json, render_text
from .rules import run_rules

DEFAULT_PATTERNS = (
    "requirements*.txt",
    "requirements*.in",
    "constraints*.txt",
    "*/requirements*.txt",
    "*/requirements*.in",
)


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for pattern in DEFAULT_PATTERNS:
                paths.extend(glob.glob(os.path.join(target, pattern)))
            continue
        matched = glob.glob(target)
        paths.extend(matched if matched else [target])
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockvet",
        description=(
            "Audit pip requirements files for supply-chain risks: "
            "unpinned packages, direct URLs, index overrides and hash coverage."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="requirements files, or directories to scan (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print the rule names and exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_rules:
        from .rules import RULE_IDS

        for name in RULE_IDS:
            print(name)
        return 0

    paths = expand_targets(args.targets)
    if not paths:
        print("lockvet: no requirements files matched", file=sys.stderr)
        return 2

    parsed_files: List[ParsedFile] = []
    missing: List[str] = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            missing.append(path)
            continue
        parsed_files.append(parse_file(path, text))

    if missing:
        for path in missing:
            print(f"lockvet: cannot read {path}", file=sys.stderr)
        if not parsed_files:
            return 2

    findings = run_rules(parsed_files)
    report = Report(findings=findings, files_scanned=len(parsed_files))
    ordered = report.sorted_findings()

    if args.format == "json":
        print(render_json(report, ordered))
    else:
        print(render_text(report, ordered))

    if args.fail_on == "never":
        return 0
    return exit_code(report, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
