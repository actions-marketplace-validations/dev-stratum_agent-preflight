"""Portable paths and presentation helpers for offline reports."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path, PureWindowsPath

from agent_preflight.models import Finding

_URL = re.compile(r"""(?i)\b(https?://)[^'"\s<>]+""")
_PRIVATE = re.compile(
    r"(?i)\b(?:api[_-]?key|password|authorization|access[_-]?token|auth[_-]?token|secret[_-]?key|mcp-session-id)"
    r"""["']?\s*[:=]"""
)
_MARKDOWN = str.maketrans({
    "|": r"\|", "\r": " ", "\n": " ", chr(96): "&#96;",
    "<": "&lt;", ">": "&gt;", "[": "&#91;", "]": "&#93;",
})


def markdown_cell(value: object) -> str:
    """Keep untrusted text in a single inert table cell."""
    return str(value).translate(_MARKDOWN)


def portable_path(label: str, root: Path | None) -> str:
    """Preserve project-relative paths, including when invoked from a subdirectory."""
    path = Path(label)
    if path.is_absolute() and root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.name
    if PureWindowsPath(label).anchor or ".." in PureWindowsPath(label).parts:
        return PureWindowsPath(label).name
    return label.replace("\\", "/")


def public_endpoint(value: str) -> str:
    """Retain scheme and authority only, omitting user info and opaque URL parts."""
    scheme, sep, remainder = value.partition("://")
    if not sep or scheme.lower() not in ("https", "http"):
        return "[endpoint]"
    authority = re.split(r"[/\\?#]", remainder, maxsplit=1)[0].rsplit("@", 1)[-1]
    return f"{scheme.lower()}://{authority}" if authority else "[endpoint]"


def public_message(text: str) -> str:
    return _URL.sub(lambda hit: public_endpoint(hit.group()), text)


def public_finding(item: Finding, root: Path, sensitive_lines: set[int]) -> Finding:
    """Remove local paths and sensitive evidence before CLI formatting and bundling."""
    hide = (
        item.line in sensitive_lines or item.rule_id == "APF302" or item.cwe_id == "CWE-798"
        or item.reachability == "config" or bool(_PRIVATE.search(item.snippet))
        or bool(_URL.search(item.snippet))
    )
    return replace(
        item,
        file_path=portable_path(item.file_path, root),
        taint_hops=tuple(replace(hop, file_path=portable_path(hop.file_path, root)) for hop in item.taint_hops),
        message=public_message(item.message),
        remediation=public_message(item.remediation),
        snippet="[redacted]" if hide else item.snippet,
        evidence="[redacted]" if hide else item.evidence,
    )
