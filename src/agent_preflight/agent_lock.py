"""SHA-256 lockfile pinning Agent Skills, scripts, agent settings, and MCP configs."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterable

from agent_preflight.git_inputs import git_bytes
from agent_preflight.harness_scanner import is_harness_target
from agent_preflight.manifest_scanner import is_manifest_target

DEFAULT_LOCKFILE_NAME = ".agent-preflight.lock.json"


@dataclass
class LockVerificationResult:
    """Outcome of verifying repository files against a saved lockfile."""

    ok: bool
    modified: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "modified": self.modified,
            "added": self.added,
            "removed": self.removed,
        }


def _sha256_file(abs_item: Path) -> str:
    # Normalize CRLF to LF so lockfiles remain stable across Windows and Linux checkouts.
    raw_bytes = abs_item.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw_bytes).hexdigest()


def is_lockable_agent_file(abs_item: Path) -> bool:
    """Return True if abs_item belongs in the agent/skill/MCP integrity lockfile."""
    if is_manifest_target(abs_item) or is_harness_target(abs_item):
        return True
    return "skills" in {part.lower() for part in abs_item.parts[:-1]} and abs_item.suffix.lower() in (
        ".md", ".sh", ".bash", ".py", ".js", ".ts", ".json", ".yaml", ".yml",
    )


def build_lockfile(target_files: Iterable[Path], root_dir: Path) -> dict[str, object]:
    """Build a deterministic SHA-256 integrity lockfile payload."""
    base = root_dir.resolve()
    entries: dict[str, str] = {}
    for raw_item in sorted(item.resolve() for item in target_files):
        if not raw_item.is_file():
            continue
        try:
            rel_key = raw_item.relative_to(base).as_posix()
        except ValueError as exc:
            raise ValueError("Lockfile targets must be inside the project.") from exc
        if is_lockable_agent_file(Path(rel_key)):
            entries[rel_key] = f"sha256:{_sha256_file(raw_item)}"
    return {
        "schemaVersion": "1.0",
        "algorithm": "sha256-lf",
        "entries": dict(sorted(entries.items())),
    }


def verify_lockfile(lock_payload: dict[str, object], target_files: Iterable[Path], root_dir: Path) -> LockVerificationResult:
    """Verify current files on disk against a saved lockfile dictionary."""
    if lock_payload.get("schemaVersion") != "1.0" or lock_payload.get("algorithm") != "sha256-lf":
        raise ValueError("Unsupported lockfile schema or algorithm.")
    expected = lock_payload.get("entries")
    if not isinstance(expected, dict):
        raise ValueError("Lockfile entries must be an object.")
    for key, digest in expected.items():
        if (
            not isinstance(key, str) or not key or key == "." or "\\" in key or PureWindowsPath(key).anchor
            or ".." in PurePosixPath(key).parts or PurePosixPath(key).as_posix() != key
            or not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        ):
            raise ValueError("Invalid relative path or SHA-256 digest in lockfile.")
    current = build_lockfile(target_files, root_dir)["entries"]
    assert isinstance(current, dict)
    modified = sorted(k for k in expected.keys() & current.keys() if expected[k] != current[k])
    added = sorted(set(current.keys()) - set(expected.keys()))
    removed = sorted(set(expected.keys()) - set(current.keys()))
    return LockVerificationResult(
        ok=not (modified or added or removed),
        modified=modified,
        added=added,
        removed=removed,
    )


def _extract_deny_rules(raw_json: str) -> set[str]:
    loaded = json.loads(raw_json)
    if not isinstance(loaded, dict):
        raise ValueError("Invalid settings file.")
    perms = loaded.get("permissions")
    if not isinstance(perms, dict):
        return set()
    deny_list = perms.get("deny")
    if not isinstance(deny_list, list):
        return set()
    return {str(item).strip() for item in deny_list if str(item).strip()}


def check_deleted_deny_rules(
    root_dir: Path, git_ref: str, *, staged: bool = False,
) -> tuple[list[dict[str, object]], str | None]:
    """Compare tracked settings against a revision, including whole-file removal."""
    if not git_ref or git_ref.startswith("-"):
        return [], "Expected a Git revision for --verify-deny-diff."
    findings: list[dict[str, object]] = []
    base = root_dir.resolve()
    candidates = [".claude/settings.json", ".claude/settings.local.json"]
    try:
        records = git_bytes(base, ["ls-tree", "-z", git_ref, "--", *candidates])
        for record in records.split(b"\0"):
            if not record:
                continue
            metadata, name = record.split(b"\t", 1)
            mode, kind, oid = metadata.split()
            if mode not in (b"100644", b"100755") or kind != b"blob":
                continue
            rel_p = name.decode("utf-8")
            previous = git_bytes(base, ["cat-file", "blob", oid.decode("ascii")])
            old_deny = _extract_deny_rules(previous.decode("utf-8-sig"))
            if not old_deny:
                continue
            cfg = base / rel_p
            current: bytes | None = None
            if staged:
                entry = git_bytes(base, ["ls-files", "--stage", "-z", "--", rel_p])
                if entry:
                    current = git_bytes(base, ["cat-file", "blob", entry.split()[1].decode("ascii")])
            elif cfg.is_file() and not cfg.is_symlink():
                current = cfg.read_bytes()
            cur_deny = _extract_deny_rules(current.decode("utf-8-sig")) if current is not None else set()
            removed = sorted(old_deny - cur_deny)
            if removed:
                findings.append({"file": rel_p, "removed_deny_rules": removed})
    except (OSError, ValueError):
        return [], "Cannot compare deny rules. Check the Git revision and settings JSON."
    return findings, None
