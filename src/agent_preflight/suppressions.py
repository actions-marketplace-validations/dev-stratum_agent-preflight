"""Line-scoped, date-aware suppression policy shared by language front ends."""

from __future__ import annotations

import io
import re
import tokenize
from dataclasses import dataclass
from datetime import date
from typing import Iterable

from agent_preflight.rules import RULES

_DIRECTIVE = re.compile(r"preflight:\s*ignore(?:\[([^\]]*)\])?(?:\s+(.*))?", re.IGNORECASE)
_OWNER = re.compile(r"\bowner=([^\s]+)", re.IGNORECASE)
_EXPIRY = re.compile(r"\bexpires\s*=\s*(\S*)", re.IGNORECASE)


@dataclass(frozen=True)
class Suppression:
    rules: frozenset[str]
    owner: str
    expires: date | None


def python_comments(source: str) -> list[tuple[int, int, str]]:
    """Extract actual Python comments, including their zero-based columns."""
    if "preflight:" not in source.lower():
        return []
    try:
        return [
            (token.start[0], token.start[1], token.string[1:])
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
            if token.type == tokenize.COMMENT
        ]
    except (SyntaxError, tokenize.TokenError):
        return []


def parse_suppressions(
    lines: list[str], comments: Iterable[tuple[int, int, str]],
) -> dict[int, list[Suppression]]:
    """An inline comment applies to its line, a standalone one to the following line."""
    result: dict[int, list[Suppression]] = {}
    for line, column, comment in comments:
        match = _DIRECTIVE.fullmatch(comment.strip())
        if match is None or not 1 <= line <= len(lines):
            continue
        raw_ids, tail = match.groups()
        tail = tail or ""
        ids = frozenset(part.strip().upper() for part in raw_ids.split(",")) if raw_ids is not None else frozenset()
        if ids.difference(RULES) or tail.startswith("["):
            continue
        owner = _OWNER.search(tail)
        dates = _EXPIRY.findall(tail)
        expires = None
        if re.search(r"\bexpires\b", tail, re.IGNORECASE):
            if len(dates) != 1 or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", dates[0]):
                continue
            try:
                expires = date.fromisoformat(dates[0])
            except ValueError:
                continue
        target = line if lines[line - 1][:column].strip() else line + 1
        result.setdefault(target, []).append(Suppression(ids, owner.group(1) if owner else "", expires))
    return result


def check_suppression(
    directives: dict[int, list[Suppression]], line: int, rule_id: str, today: date,
) -> tuple[bool, str]:
    """Prefer a same-line directive to a preceding standalone directive."""
    for entry in reversed(directives.get(line, [])):
        if entry.rules and rule_id not in entry.rules:
            continue
        if entry.expires is not None and today > entry.expires:
            owner = f" (owner={entry.owner})" if entry.owner else ""
            return False, f" [EXPIRED suppression on {entry.expires.isoformat()}{owner}]"
        return True, ""
    return False, ""
