"""Rule set for lockvet.

Every rule is a small function over a parsed file plus the set of
requirements that share a normalized name across all files in the run.
Rules never touch the network; they only read what the requirements file says.
"""

from __future__ import annotations

import re
from typing import Dict, List, Sequence

from .model import Finding, ParsedFile, Requirement

KNOWN_BAD_HOSTS = {
    "pypi.python.org": "legacy PyPI host, redirects and no longer serves the simple index",
    "test.pypi.org": "PyPI test index should never be a production source",
}

_SHA_PINNED_INDEX = re.compile(r"^https://", re.IGNORECASE)


def rule_unpinned(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    findings = []
    for req in parsed.requirements:
        if req.from_constraint or req.editable:
            continue
        if req.url is not None:
            continue
        if req.pinned_exactly:
            continue
        if req.name is None:
            continue
        findings.append(
            Finding(
                rule="unpinned-requirement",
                severity="medium",
                message=(
                    f"{req.name} is not pinned to an exact version "
                    f"(specifier: {req.specifier or 'none'})"
                ),
                path=parsed.path,
                line=req.line,
                subject=req.name,
            )
        )
    return findings


def rule_direct_url(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    findings = []
    for req in parsed.requirements:
        if req.url is None:
            continue
        if req.url.startswith(("git+", "hg+", "svn+", "bzr+")):
            severity = "medium"
            reason = "installs from a version control checkout, not from an index release"
        elif req.editable:
            severity = "low"
            reason = "editable install points at a working copy"
        else:
            severity = "medium"
            reason = "installs from a direct URL or local path"
        findings.append(
            Finding(
                rule="direct-url",
                severity=severity,
                message=f"{req.name or req.url} {reason}",
                path=parsed.path,
                line=req.line,
                subject=req.name or req.url,
            )
        )
    return findings


def rule_unsafe_index(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    findings = []
    for url, line in parsed.extra_index_urls:
        findings.append(
            Finding(
                rule="extra-index-url",
                severity="high",
                message=(
                    "extra-index-url adds a second source for every requirement; "
                    "pip may take a same-named package from it (dependency confusion)"
                ),
                path=parsed.path,
                line=line,
                subject=url,
            )
        )
    for url, line in parsed.index_urls:
        if not _SHA_PINNED_INDEX.match(url):
            findings.append(
                Finding(
                    rule="insecure-index-url",
                    severity="high",
                    message=f"index-url is not served over HTTPS: {url}",
                    path=parsed.path,
                    line=line,
                    subject=url,
                )
            )
        host = _host_of(url)
        if host in KNOWN_BAD_HOSTS:
            findings.append(
                Finding(
                    rule="deprecated-index-host",
                    severity="low",
                    message=f"index host {host} is not for production use: {KNOWN_BAD_HOSTS[host]}",
                    path=parsed.path,
                    line=line,
                    subject=host,
                )
            )
    for host, line in parsed.trusted_hosts:
        findings.append(
            Finding(
                rule="trusted-host",
                severity="medium",
                message=(
                    f"trusted-host {host} disables TLS verification for that host, "
                    "so a tampered download is not detected"
                ),
                path=parsed.path,
                line=line,
                subject=host,
            )
        )
    for url, line in parsed.find_links:
        if not _SHA_PINNED_INDEX.match(url):
            findings.append(
                Finding(
                    rule="insecure-find-links",
                    severity="medium",
                    message=f"find-links points at a non-HTTPS location: {url}",
                    path=parsed.path,
                    line=line,
                    subject=url,
                )
            )
    return findings


def _host_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].split("@")[-1].split(":")[0].lower()


def rule_hash_coverage(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    findings = []
    if not parsed.requirements:
        return findings
    if parsed.require_hashes:
        missing = [
            r
            for r in parsed.requirements
            if not r.hashes and not r.from_constraint and r.name is not None
        ]
        for req in missing:
            findings.append(
                Finding(
                    rule="require-hashes-missing",
                    severity="high",
                    message=(
                        f"--require-hashes is set but {req.name} has no --hash, "
                        "so pip will refuse the install"
                    ),
                    path=parsed.path,
                    line=req.line,
                    subject=req.name,
                )
            )
        return findings

    total = sum(1 for r in parsed.requirements if not r.from_constraint and r.name is not None)
    hashed = sum(
        1
        for r in parsed.requirements
        if r.hashes and not r.from_constraint and r.name is not None
    )
    if total and hashed == 0:
        findings.append(
            Finding(
                rule="no-hashes",
                severity="low",
                message=(
                    "no requirement carries a --hash; enable --require-hashes "
                    "to verify downloaded artefacts"
                ),
                path=parsed.path,
                line=parsed.requirements[0].line,
                subject="",
            )
        )
    elif total and hashed < total:
        findings.append(
            Finding(
                rule="partial-hashes",
                severity="low",
                message=f"{hashed} of {total} requirements have hashes; the rest are unverified",
                path=parsed.path,
                line=parsed.requirements[0].line,
                subject="",
            )
        )
    return findings


def rule_duplicates(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    findings = []
    seen: Dict[str, Requirement] = {}
    for req in parsed.requirements:
        key = req.normalized_name
        if key is None:
            continue
        if key in seen:
            first = seen[key]
            if first.specifier != req.specifier:
                findings.append(
                    Finding(
                        rule="conflicting-requirement",
                        severity="medium",
                        message=(
                            f"{req.name} is listed twice with different specifiers "
                            f"('{first.specifier}' on line {first.line}, '{req.specifier}' here)"
                        ),
                        path=parsed.path,
                        line=req.line,
                        subject=req.name,
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule="duplicate-requirement",
                        severity="low",
                        message=f"{req.name} is listed twice with the same specifier (line {first.line})",
                        path=parsed.path,
                        line=req.line,
                        subject=req.name,
                    )
                )
            continue
        seen[key] = req
    return findings


def rule_pin_drift(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    """Report packages pinned to two different versions across the file set."""
    findings = []
    for req in parsed.requirements:
        key = req.normalized_name
        if key is None or not req.pinned_exactly:
            continue
        peers = by_name.get(key, [])
        other = next(
            (
                p
                for p in peers
                if p.pinned_exactly
                and p.specifier != req.specifier
                and p.path != req.path
            ),
            None,
        )
        if other is None:
            continue
        # Report only from the file that sorts later, so each drift appears once.
        if other.path > req.path:
            continue
        findings.append(
            Finding(
                rule="pin-drift",
                severity="medium",
                message=(
                    f"{req.name} is pinned to {req.specifier} here but "
                    f"{other.specifier} in {other.path}:{other.line}"
                ),
                path=parsed.path,
                line=req.line,
                subject=req.name,
            )
        )
    return findings


def rule_unsafe_extras(parsed: ParsedFile, by_name: Dict[str, List[Requirement]]) -> List[Finding]:
    findings = []
    for req in parsed.requirements:
        if "all" in req.extras:
            findings.append(
                Finding(
                    rule="extras-all",
                    severity="low",
                    message=(
                        f"{req.name}[all] pulls every optional dependency, "
                        "which usually means more attack surface than needed"
                    ),
                    path=parsed.path,
                    line=req.line,
                    subject=req.name,
                )
            )
    return findings


RULES = (
    rule_unpinned,
    rule_direct_url,
    rule_unsafe_index,
    rule_hash_coverage,
    rule_duplicates,
    rule_pin_drift,
    rule_unsafe_extras,
)

# Every rule id this tool can emit, for --list-rules and documentation.
RULE_IDS = (
    "unpinned-requirement",
    "direct-url",
    "extra-index-url",
    "insecure-index-url",
    "deprecated-index-host",
    "trusted-host",
    "insecure-find-links",
    "require-hashes-missing",
    "no-hashes",
    "partial-hashes",
    "duplicate-requirement",
    "conflicting-requirement",
    "pin-drift",
    "extras-all",
)


def run_rules(parsed_files: Sequence[ParsedFile]) -> List[Finding]:
    by_name: Dict[str, List[Requirement]] = {}
    for parsed in parsed_files:
        for req in parsed.requirements:
            key = req.normalized_name
            if key is None:
                continue
            by_name.setdefault(key, []).append(req)

    findings: List[Finding] = []
    for parsed in parsed_files:
        for rule in RULES:
            findings.extend(rule(parsed, by_name))
    return findings
