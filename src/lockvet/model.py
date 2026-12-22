"""Data structures shared by the parser, rules and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


def severity_rank(name: str) -> int:
    return SEVERITY_ORDER.get(name, 0)


@dataclass(frozen=True)
class Requirement:
    """One requirement line, as far as this tool cares about it."""

    raw: str
    line: int
    name: Optional[str]
    extras: Tuple[str, ...] = ()
    specifier: str = ""
    marker: Optional[str] = None
    url: Optional[str] = None
    editable: bool = False
    hashes: Tuple[str, ...] = ()
    from_constraint: bool = False
    path: str = ""

    @property
    def normalized_name(self) -> Optional[str]:
        if self.name is None:
            return None
        return self.name.lower().replace("_", "-").replace(".", "-")

    @property
    def pinned_exactly(self) -> bool:
        """True only for a plain ``==x.y.z`` pin without a trailing wildcard."""
        if not self.specifier:
            return False
        parts = [p.strip() for p in self.specifier.split(",") if p.strip()]
        if len(parts) != 1:
            return False
        part = parts[0]
        if not part.startswith("==") or part.startswith("==="):
            return False
        value = part[2:].strip()
        return bool(value) and not value.endswith("*")


@dataclass
class ParsedFile:
    path: str
    requirements: List[Requirement] = field(default_factory=list)
    index_urls: List[Tuple[str, int]] = field(default_factory=list)
    extra_index_urls: List[Tuple[str, int]] = field(default_factory=list)
    find_links: List[Tuple[str, int]] = field(default_factory=list)
    trusted_hosts: List[Tuple[str, int]] = field(default_factory=list)
    require_hashes: bool = False
    includes: List[Tuple[str, int]] = field(default_factory=list)
    constraints: List[Tuple[str, int]] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    path: str
    line: int
    subject: str = ""

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "subject": self.subject,
        }


@dataclass
class Report:
    findings: List[Finding]
    files_scanned: int

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-severity_rank(f.severity), f.path, f.line, f.rule),
        )

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    @property
    def worst(self) -> Optional[str]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=severity_rank)
