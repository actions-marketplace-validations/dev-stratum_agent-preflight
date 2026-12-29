"""Shared extraction of configured model IDs for migration checks and inventory."""

from __future__ import annotations

import ast
from datetime import date
from typing import Iterator

from agent_preflight.models import Category, Finding
from agent_preflight.rules import is_rule_table_name, match_retired_model, retired_route


def python_routes(tree: ast.Module) -> Iterator[tuple[str, int]]:
    """Use the same direct literal value positions for scan and inventory."""
    for node in ast.walk(tree):
        candidates: list[ast.expr | None]
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and is_rule_table_name(t.id) for t in node.targets):
                continue
            candidates = [node.value]
        elif isinstance(node, (ast.AnnAssign, ast.Return, ast.keyword)):
            candidates = [node.value]
        elif isinstance(node, ast.Call):
            candidates = list(node.args)
        elif isinstance(node, ast.Dict):
            candidates = list(node.values)
        else:
            continue
        for val in candidates:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                ep = retired_route(val.value)
                if ep is not None:
                    yield ep, val.lineno


def configured_models(
    data: dict[str, object], source_lines: list[str], locations: dict[str, int] | None = None,
) -> Iterator[tuple[str, int]]:
    """Read only model settings, preserving dotted profile and list locations."""
    line_map = locations or {}

    def location(key: str, value: str) -> int:
        if key in line_map:
            return line_map[key]
        return next((i for i, line in enumerate(source_lines, 1) if value in line), 1)

    for key in ("model", "review_model", "small_model", "weak-model", "editor-model"):
        value = data.get(key)
        if isinstance(value, str):
            yield value, location(key, value)
    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for name, profile in profiles.items():
            if isinstance(profile, dict):
                for key in ("model", "review_model"):
                    value = profile.get(key)
                    if isinstance(value, str):
                        yield value, location(f"profiles.{name}.{key}", value)
    models = data.get("models")
    if isinstance(models, list):
        for index, entry in enumerate(models):
            if isinstance(entry, dict) and isinstance(entry.get("model"), str):
                yield entry["model"], location(f"models[{index}].model", entry["model"])


def _check_model_value(
    raw_model: str,
    file_label: str,
    line_no: int,
    extra_retirements: dict[str, tuple[str, str, str]] | None,
    reference_date: date | None,
) -> Finding | None:
    cleaned = raw_model.strip()
    candidate = cleaned if extra_retirements and cleaned.lower() in extra_retirements else cleaned.split("/", 1)[-1]
    hit = match_retired_model(candidate, extra_retirements=extra_retirements, reference_date=reference_date)
    if hit is None:
        return None
    _key, sunset_iso, status, repl_note, sev, delta_days = hit
    timing = f"shut down on {sunset_iso}" if status == "shutdown" else f"retires in {delta_days}d ({sunset_iso})"
    return Finding(
        rule_id="APF001",
        severity=sev,
        category=Category.MIGRATION,
        message=f"Model '{cleaned}' {timing}. Migrate to {repl_note}.",
        file_path=file_label,
        line=max(1, line_no),
        snippet=cleaned[:120],
        remediation=f"Replace '{cleaned}' with {repl_note.split(' (', 1)[0]}.",
        confidence="high",
        reachability="config",
    )


def check_configured_models(
    data: dict[str, object],
    lines: list[str],
    file_label: str,
    extra_retirements: dict[str, tuple[str, str, str]] | None,
    reference_date: date | None,
    locations: dict[str, int] | None = None,
) -> list[Finding]:
    results = []
    for model, line in configured_models(data, lines, locations):
        match = _check_model_value(model, file_label, line, extra_retirements, reference_date)
        if match is not None:
            results.append(match)
    return results
