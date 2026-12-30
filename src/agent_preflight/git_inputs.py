"""Read zero-context Git hunks and staged blobs without changing the working tree."""

from __future__ import annotations

import ast
import io
import os
import re
import subprocess
from pathlib import Path
from typing import Sequence

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def git_bytes(root: Path, args: Sequence[str], data: bytes = b"") -> bytes:
    """Use only local objects, including in partial clones."""
    result = subprocess.run(
        ["git", *args], cwd=root, input=data, capture_output=True, check=False,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
    )
    if result.returncode:
        raise ValueError("Git could not read the requested revision or index. Check the ref and checkout depth.")
    return result.stdout


def _parse_unified_diff_hunks(diff_text: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    current: str | None = None
    in_hunk = False
    for line in diff_text.split("\n"):
        if line.startswith("diff --git "):
            current = None
            in_hunk = False
        elif not in_hunk and line.startswith("+++ "):
            name = line[4:].rstrip("\t\r")
            if name.startswith('"'):
                name = ast.literal_eval(name)
            current = name[2:] if name.startswith("b/") else None
            if current is not None:
                changed.setdefault(current, set())
        elif current is not None and line.startswith("@@ "):
            header = _HUNK_HEADER_RE.match(line)
            if header:
                in_hunk = True
                start = int(header.group(1))
                count = int(header.group(2) or "1")
                changed[current].update(range(start, start + count))
    return changed


def git_diff_hunks(root: Path, diff_ref: str, staged: bool) -> dict[str, set[int]]:
    if diff_ref.startswith("-"):
        raise ValueError("--diff expects a Git revision.")
    args = [
        "-c", "core.quotePath=false", "diff", "-U0", "--relative", "--no-color", "--no-ext-diff",
        "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "--cached" if staged else diff_ref, "--", ".",
    ]
    return _parse_unified_diff_hunks(git_bytes(root, args).decode("utf-8", errors="replace"))


def index_entries(root: Path) -> dict[Path, bytes]:
    """List stage-zero regular files only, with paths relative to the project."""
    result: dict[Path, bytes] = {}
    for record in git_bytes(root, ["ls-files", "--stage", "-z", "--", "."]).split(b"\0"):
        if not record:
            continue
        metadata, name = record.split(b"\t", 1)
        mode, oid, stage = metadata.split()
        if stage != b"0":
            raise ValueError("Resolve unmerged index entries before using --staged.")
        if mode in (b"100644", b"100755"):
            result[root / name.decode("utf-8")] = oid
    return result


def read_index(entries: dict[Path, bytes], paths: list[Path], root: Path) -> dict[Path, str]:
    """Batch Git reads by object ID. No staged code is executed or checked out."""
    sources: dict[Path, str] = {}
    for start in range(0, len(paths), 128):
        batch = paths[start : start + 128]
        request = b"".join(entries[path] + b"\n" for path in batch)
        stream = io.BytesIO(git_bytes(root, ["cat-file", "--batch"], request))
        for path in batch:
            header = stream.readline().split()
            if len(header) != 3 or header[0] != entries[path] or header[1] != b"blob":
                raise ValueError("Cannot read staged file contents.")
            size = int(header[2])
            blob = stream.read(size)
            if len(blob) != size or stream.read(1) != b"\n":
                raise ValueError("Truncated Git object stream.")
            sources[path] = blob.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    return sources
