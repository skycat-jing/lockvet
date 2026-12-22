"""Parse pip requirements files into structured records.

The parser is deliberately small: it understands the subset of pip's
requirements format that matters for a supply-chain review, and it keeps
line numbers so every finding can point back at the source.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from dataclasses import replace

from .model import ParsedFile, Requirement

_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_EXTRAS_RE = re.compile(r"\[([^\]]*)\]")
_HASH_RE = re.compile(r"--hash[= ]([A-Za-z0-9]+:[0-9a-fA-F]+)")
_MARKER_RE = re.compile(r";\s*(.+)$")
_DIRECT_REF_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*@\s*")

_INDEX_OPTS = ("-i", "--index-url")
_EXTRA_INDEX_OPTS = ("--extra-index-url",)
_FIND_LINKS_OPTS = ("-f", "--find-links")
_TRUSTED_HOST_OPTS = ("--trusted-host",)
_REQUIREMENT_OPTS = ("-r", "--requirement")
_CONSTRAINT_OPTS = ("-c", "--constraint")

# Global options that carry a value but are irrelevant to the audit.
_IGNORED_VALUE_OPTS = {
    "--pre",
    "--prefer-binary",
    "--no-binary",
    "--only-binary",
    "--python-version",
    "--platform",
    "--implementation",
    "--abi",
    "--src",
    "--prefix",
    "--root",
    "--target",
    "--upgrade-strategy",
    "--progress-bar",
    "--config-settings",
    "--global-option",
    "--install-option",
    "--no-index",
    "--use-feature",
    "--use-deprecated",
}

_FLAG_OPTS = {
    "--require-hashes",
    "--no-deps",
    "--pre",
    "--no-index",
    "--no-build-isolation",
    "--prefer-binary",
    "--no-cache-dir",
}


def split_option(text: str) -> Tuple[str, str]:
    """Split ``--opt=value`` or ``--opt value`` into (option, value)."""
    for sep in ("=", " "):
        if sep in text:
            head, _, tail = text.partition(sep)
            if head.startswith("-"):
                return head, tail.strip().strip("'\"")
    return text.strip(), ""


def _strip_inline_comment(line: str) -> str:
    """Drop a ``#`` comment that is not inside quotes.

    pip only treats ``#`` as a comment at the start of a line or after
    whitespace, so ``pkg#egg=name`` inside a URL survives.
    """
    quote: Optional[str] = None
    for idx, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def logical_lines(text: str) -> List[Tuple[int, str]]:
    """Yield (line number, joined content) with continuations resolved."""
    out: List[Tuple[int, str]] = []
    buffer = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = _strip_inline_comment(raw).rstrip()
        if not buffer:
            start = number
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        if buffer.strip():
            out.append((start, buffer.strip()))
        buffer = ""
    if buffer.strip():
        out.append((start, buffer.strip()))
    return out


def parse_requirement(text: str, line: int, from_constraint: bool = False) -> Optional[Requirement]:
    """Parse a single requirement expression. Returns None for non-requirements."""
    original = text
    editable = False
    if text.startswith(("-e ", "--editable ")):
        editable = True
        text = split_option(text)[1]

    hashes = tuple(h.strip() for h in _HASH_RE.findall(text))
    text = _HASH_RE.sub("", text).strip()

    marker = None
    match = _MARKER_RE.search(text)
    if match and "://" not in text[: match.start()]:
        marker = match.group(1).strip()
        text = text[: match.start()].strip()

    url = None
    direct_ref = _DIRECT_REF_RE.match(text)
    if direct_ref:
        name = direct_ref.group(1)
        extras_text = direct_ref.group(2)
        extras = tuple(
            e.strip() for e in (extras_text or "").split(",") if e.strip()
        )
        rest = text[direct_ref.end():].strip()
        return Requirement(
            raw=original,
            line=line,
            name=name,
            extras=extras,
            url=rest,
            editable=editable,
            hashes=hashes,
            marker=marker,
            from_constraint=from_constraint,
        )

    if "://" in text or text.startswith(("git+", "hg+", "svn+", "bzr+")):
        url = text
        return Requirement(
            raw=original,
            line=line,
            name=_egg_name(text),
            url=url,
            editable=editable,
            hashes=hashes,
            marker=marker,
            from_constraint=from_constraint,
        )

    if text.startswith((".", "/", "~")) or text.endswith((".whl", ".tar.gz")):
        return Requirement(
            raw=original,
            line=line,
            name=None,
            url=text,
            editable=editable,
            hashes=hashes,
            marker=marker,
            from_constraint=from_constraint,
        )

    name_match = _NAME_RE.match(text)
    if not name_match:
        return None
    name = name_match.group(1)
    rest = text[name_match.end():]

    extras: Tuple[str, ...] = ()
    extras_match = _EXTRAS_RE.match(rest)
    if extras_match:
        extras = tuple(e.strip() for e in extras_match.group(1).split(",") if e.strip())
        rest = rest[extras_match.end():]

    specifier = rest.strip()
    if specifier.startswith("@"):
        specifier = ""
        url = rest.strip()[1:].strip()

    return Requirement(
        raw=original,
        line=line,
        name=name,
        extras=extras,
        specifier=specifier,
        marker=marker,
        url=url,
        editable=editable,
        hashes=hashes,
        from_constraint=from_constraint,
    )


def _egg_name(url: str) -> Optional[str]:
    match = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", url)
    if match:
        return match.group(1)
    tail = url.rstrip("/").rsplit("/", 1)[-1]
    tail = tail.split("?", 1)[0]
    if tail.endswith(".git"):
        return tail[:-4]
    return None


def parse_file(path: str, text: str) -> ParsedFile:
    parsed = ParsedFile(path=path)
    for line, content in logical_lines(text):
        head = content.split(" ", 1)[0]
        option, value = split_option(content)

        if option in _INDEX_OPTS:
            parsed.index_urls.append((value, line))
            continue
        if option in _EXTRA_INDEX_OPTS:
            parsed.extra_index_urls.append((value, line))
            continue
        if option in _FIND_LINKS_OPTS:
            parsed.find_links.append((value, line))
            continue
        if option in _TRUSTED_HOST_OPTS:
            parsed.trusted_hosts.append((value, line))
            continue
        if option in _REQUIREMENT_OPTS:
            parsed.includes.append((value, line))
            continue
        if option in _CONSTRAINT_OPTS:
            parsed.constraints.append((value, line))
            continue
        if option in ("-e", "--editable"):
            requirement = parse_requirement(f"-e {value}", line)
            if requirement is not None:
                parsed.requirements.append(replace(requirement, path=path))
            continue
        if option == "--require-hashes":
            parsed.require_hashes = True
            continue
        if head in _IGNORED_VALUE_OPTS or option in _FLAG_OPTS:
            continue
        if content.startswith("-"):
            continue

        requirement = parse_requirement(content, line, from_constraint=option in ("-c", "--constraint"))
        if requirement is not None:
            parsed.requirements.append(replace(requirement, path=path))
    return parsed
