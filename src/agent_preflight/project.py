"""Project settings, target discovery and portable file labels for offline commands."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Sequence

from agent_preflight.agent_lock import is_lockable_agent_file
from agent_preflight.dep_scanner import is_python_dep_target
from agent_preflight.extra_lang_scanner import is_extra_lang_target
from agent_preflight.harness_scanner import is_harness_target
from agent_preflight.manifest_scanner import is_manifest_target
from agent_preflight.rules import RULES

_PY_EXTS: frozenset[str] = frozenset({".py"})
_JS_EXTS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".mjs", ".cjs"})
_GO_EXTS: frozenset[str] = frozenset({".go"})
_RS_EXTS: frozenset[str] = frozenset({".rs"})
_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "node_modules", ".venv", "venv", "dist", "build", "target",
})


def iso_date(value: str) -> date:
    """Accept a complete calendar date consistently on every supported Python."""
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return date.fromisoformat(value)
    raise ValueError("expected a date in YYYY-MM-DD format")


def reference_day(value: str) -> date:
    if not value:
        return datetime.now(timezone.utc).date()
    try:
        return iso_date(value)
    except ValueError as exc:
        raise ValueError("invalid --reference-date, expected YYYY-MM-DD") from exc


def _linked(path: Path) -> bool:
    """Treat Windows junctions as links even before Path.is_junction was added."""
    if sys.platform == "win32":
        return bool(path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return path.is_symlink()


def _find_project_config(start_dir: Path) -> Path | None:
    cur = start_dir.resolve()
    for parent in (cur, *cur.parents):
        candidate = parent / ".preflight.json"
        if candidate.is_file():
            if _linked(candidate):
                raise ValueError(".preflight.json must be a regular file.")
            return candidate
        if (parent / ".git").exists():
            break
    return None


def _strings(value: object, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ValueError(f".preflight.json {name} must be a list of non-empty strings.")
    return [v.strip() for v in value]


def validate_rules(rules: set[str]) -> None:
    unknown = rules.difference(RULES)
    if unknown:
        raise ValueError(f"Unknown rule ID(s): {', '.join(sorted(unknown))}.")


def _retirements(value: object) -> dict[str, tuple[str, str, str]]:
    if not isinstance(value, dict):
        raise ValueError(".preflight.json custom_retirements must be an object.")
    result: dict[str, tuple[str, str, str]] = {}
    for model, spec in value.items():
        if not model.strip() or not isinstance(spec, dict) or not isinstance(spec.get("sunset"), str):
            raise ValueError("Each custom retirement needs a model ID and a sunset date.")
        sunset = iso_date(spec["sunset"])
        replacement = spec.get("replacement", "supported model")
        note = spec.get("note", "Custom policy retirement.")
        if not isinstance(replacement, str) or not isinstance(note, str):
            raise ValueError("Retirement replacement and note must be strings.")
        result[model.strip().lower()] = sunset.isoformat(), replacement, note
    return result


@dataclass(frozen=True)
class Project:
    root: Path
    excludes: list[str]
    disabled: set[str]
    retirements: dict[str, tuple[str, str, str]]
    fail_on: str
    baseline: str

    def targets(
        self, paths: Sequence[str], *, lock: bool = False, indexed: set[Path] | None = None,
    ) -> list[Path]:
        return _collect_targets(
            paths, self.root, self.excludes, _load_ignore_patterns(self.root), lock=lock, indexed=indexed,
        )


def load_project(no_config: bool = False, exclude: str = "") -> Project:
    cwd = Path.cwd().resolve()
    cfg_file = None if no_config else _find_project_config(cwd)
    cfg: dict[str, object] = {}
    if cfg_file:
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValueError("Cannot read .preflight.json as UTF-8 JSON.") from exc
        if not isinstance(data, dict):
            raise ValueError(".preflight.json must contain a JSON object.")
        cfg = data
    excludes = _strings(cfg.get("exclude", []), "exclude")
    excludes.extend(part.strip() for part in exclude.split(",") if part.strip())
    disabled = {rid.upper() for rid in _strings(cfg.get("disable", []), "disable")}
    validate_rules(disabled)
    fail_on = str(cfg.get("fail_on", "error")).lower()
    if fail_on not in ("error", "warning", "note", "none"):
        raise ValueError("Invalid .preflight.json fail_on threshold.")
    baseline = cfg.get("baseline", "")
    if not isinstance(baseline, str):
        raise ValueError(".preflight.json baseline must be a file name.")
    return Project(
        cfg_file.parent if cfg_file else cwd, excludes, disabled,
        _retirements(cfg.get("custom_retirements", {})), fail_on, baseline,
    )


def _load_ignore_patterns(base_dir: Path) -> list[str]:
    patterns: list[str] = []
    for fname in (".gitignore", ".preflightignore"):
        path = base_dir / fname
        if path.is_file() and not _linked(path):
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                pattern = line.strip().replace("\\", "/")
                if pattern and not pattern.startswith("#"):
                    patterns.append(pattern)
    return patterns


def _is_scannable_file(target_file: Path) -> bool:
    ext = target_file.suffix.lower()
    if ext in _PY_EXTS or ext in _JS_EXTS or ext in _GO_EXTS or ext in _RS_EXTS:
        return True
    if is_extra_lang_target(target_file):
        return True
    if target_file.name.lower() == "package.json" or is_python_dep_target(target_file) or is_harness_target(target_file):
        return True
    return is_manifest_target(target_file)


def _ignored(relative: str, patterns: list[str], *, directory: bool) -> bool:
    """Support ordered root ignore rules, directory patterns and negation."""
    ignored = False
    parts = relative.split("/")
    for raw in patterns:
        negated = raw.startswith("!")
        pat = raw[1:] if negated else raw
        if pat.endswith("/") and not directory:
            continue
        name = pat.strip("/")
        if not name:
            continue
        if "/" in name or pat.startswith("/"):
            match = fnmatch.fnmatchcase(relative, name)
            if name.startswith("**/"):
                match = match or fnmatch.fnmatchcase(relative, name[3:])
        else:
            match = fnmatch.fnmatchcase(parts[-1], name)
        if match:
            ignored = not negated
    return ignored


def _raise_walk_error(error: OSError) -> None:
    raise error


def _collect_targets(
    raw_paths: Sequence[str],
    base_dir: Path,
    excludes: list[str],
    ignore_pats: list[str] | None = None,
    *,
    lock: bool = False,
    indexed: set[Path] | None = None,
) -> list[Path]:
    """Prune ignored trees before descent and avoid following links off the project."""
    root = base_dir.resolve()
    patterns = ignore_pats or []
    fragments = [p.strip().replace("\\", "/").strip("/") for p in excludes]
    seen: set[Path] = set()

    def excluded(path: Path, *, directory: bool, explicit: bool = False) -> bool:
        relative = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name
        if any(part and part in relative for part in fragments):
            return True
        return not explicit and _ignored(relative, patterns, directory=directory)

    def add(path: Path, *, explicit: bool = False) -> None:
        label = path.relative_to(root) if path.is_relative_to(root) else path
        if not (is_lockable_agent_file(label) if lock else _is_scannable_file(label)):
            return
        if excluded(path, directory=False, explicit=explicit):
            return
        if indexed is not None or (path.is_file() and not _linked(path)):
            seen.add(path)

    for raw in raw_paths:
        entry = Path(raw)
        if indexed is not None:
            selected = Path(os.path.abspath(entry))
            if selected not in indexed and not selected.exists():
                selected = Path(os.path.abspath(root / raw))
            if selected in indexed:
                add(selected, explicit=True)
                continue
            matched = False
            for path in indexed:
                if not path.is_relative_to(selected):
                    continue
                matched = True
                parents = path.relative_to(selected).parents
                if any(
                    rel.name in _SKIP_DIRS or rel.name.endswith(".egg-info")
                    or excluded(selected / rel, directory=True) for rel in parents if rel.name
                ):
                    continue
                add(path)
            if not matched and not selected.exists():
                raise ValueError(f"Target not found: {entry.name}")
            continue
        if not entry.exists():
            entry = root / raw
        if not entry.exists():
            raise ValueError(f"Target not found: {entry.name}")
        if _linked(entry):
            raise ValueError(f"Linked targets are not supported: {entry.name}")
        resolved = entry.resolve()
        if resolved.is_file():
            add(resolved, explicit=True)
            continue
        if not resolved.is_dir():
            raise ValueError(f"Expected a regular file or directory: {entry.name}")
        for current, dirs, files in os.walk(resolved, onerror=_raise_walk_error):
            folder = Path(current)
            dirs[:] = [
                name for name in dirs
                if name not in _SKIP_DIRS and not name.endswith(".egg-info")
                and not excluded(folder / name, directory=True) and not _linked(folder / name)
            ]
            for filename in files:
                add(folder / filename)
    return sorted(seen, key=lambda path: path.as_posix())
