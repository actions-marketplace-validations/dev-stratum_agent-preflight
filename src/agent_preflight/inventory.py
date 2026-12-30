"""Offline AI-BOM (Bill of AI Materials) inventory and retirement countdown builder."""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterable

from agent_preflight.clike_lexer import index_bindings, index_objects, tokenize_clike
from agent_preflight.harness_scanner import detect_harness_name, is_harness_target
from agent_preflight.manifest_scanner import is_manifest_target
from agent_preflight.model_settings import configured_models, python_routes
from agent_preflight.reporting import markdown_cell, portable_path, public_endpoint
from agent_preflight.rules import (
    RETIRED_API_ENDPOINTS,
    extract_finetune_base_model,
    infer_model_provider,
    is_known_model_id,
    is_rule_table_name,
    match_retired_model,
    resolve_retirement_status,
    retired_route,
)
from agent_preflight.structured_data import parse_toml, parse_yaml_lite

_CLIKE_LANG_MAP: dict[str, str] = {
    ".ts": "js",
    ".tsx": "js",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".go": "go",
    ".rs": "rs",
}


@dataclass(frozen=True)
class ModelUsage:
    """Aggregated usage entry for one model ID across scanned files."""

    model_id: str
    provider: str
    is_fine_tune: bool
    base_model: str | None
    status: str
    sunset_date: str | None
    days_remaining: int | None
    replacement: str | None
    locations: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "provider": self.provider,
            "is_fine_tune": self.is_fine_tune,
            "base_model": self.base_model,
            "status": self.status,
            "sunset_date": self.sunset_date,
            "days_remaining": self.days_remaining,
            "replacement": self.replacement,
            "locations": list(self.locations),
        }


@dataclass(frozen=True)
class McpServerEntry:
    """Single MCP server entry discovered in a configuration file."""

    name: str
    source_file: str
    transport: str
    launcher: str
    pinned: bool | None

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "source_file": self.source_file,
            "transport": self.transport,
            "launcher": self.launcher,
            "pinned": self.pinned,
        }


@dataclass
class InventoryReport:
    """Deterministic AI-BOM report across a codebase."""

    files_scanned: int
    models: list[ModelUsage] = field(default_factory=list)
    endpoints: list[dict[str, object]] = field(default_factory=list)
    mcp_servers: list[McpServerEntry] = field(default_factory=list)
    agent_skills: list[str] = field(default_factory=list)
    agent_harnesses: list[str] = field(default_factory=list)
    earliest_breakage: dict[str, object] | None = None
    reference_date: str = ""

    def due_within(self, days: int) -> bool:
        """Include overdue items and the final day of the requested window."""
        if days < 0:
            raise ValueError("--fail-within must be non-negative.")
        earliest = self.earliest_breakage
        remaining = earliest.get("days_remaining") if earliest else None
        return isinstance(remaining, int) and remaining <= days

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "reference_date": self.reference_date,
            "earliest_breakage": self.earliest_breakage,
            "models": [item.to_dict() for item in self.models],
            "endpoints": self.endpoints,
            "mcp_servers": [item.to_dict() for item in self.mcp_servers],
            "agent_skills": self.agent_skills,
            "agent_harnesses": self.agent_harnesses,
        }


_PACKAGE = re.compile(r"(?:@[\w.-]+/)?[\w.-]+(?:\[[\w,.-]+\])?(?:(?:@|==)[\w.+~^*<>-]+)?")
_EXACT_PIN = re.compile(r"(?:@(?:\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?|[a-fA-F0-9]{7,40})|==\d+(?:\.\d+)+(?:[a-zA-Z][\w.-]*)?)$")


def _launcher(cmd: str, args: list[str], endpoint: str, transport: str) -> tuple[str, bool | None]:
    if endpoint:
        return public_endpoint(endpoint), None
    leaf = cmd.replace("\\", "/").rsplit("/", 1)[-1]
    if not re.fullmatch(r"[\w.-]+", leaf):
        return transport, None
    runner = re.sub(r"\.(cmd|exe)$", "", leaf.lower())
    if runner not in ("npx", "uvx", "pipx", "bunx"):
        return leaf, None
    for arg in args:
        if arg in ("-y", "--yes", "--no-install", "--", "--quiet") or (runner == "pipx" and arg == "run"):
            continue
        if arg.startswith("-") or not _PACKAGE.fullmatch(arg):
            return runner, None
        return f"{runner} {arg}", bool(_EXACT_PIN.search(arg))
    return runner, None


def _entry_from_mcp_dict(srv_name: str, srv_cfg: dict[str, object], rel_file: str) -> McpServerEntry:
    raw_cmd = srv_cfg.get("command", "")
    if isinstance(raw_cmd, list) and raw_cmd:
        cmd = str(raw_cmd[0] or "").strip()
        extra_args = [str(x) for x in raw_cmd[1:]]
    else:
        cmd = str(raw_cmd or "").strip()
        extra_args = []
    raw_args = srv_cfg.get("args", [])
    args_list = extra_args + ([str(x) for x in raw_args] if isinstance(raw_args, list) else [])
    url_val = str(srv_cfg.get("url", "") or srv_cfg.get("endpoint", "") or "").strip()
    transport = str(srv_cfg.get("transport", "") or srv_cfg.get("type", "") or ("http" if url_val else "stdio")).lower()
    launcher, pinned = _launcher(cmd, args_list, url_val, transport)
    return McpServerEntry(
        name=srv_name.strip() or "unnamed",
        source_file=rel_file,
        transport=transport,
        launcher=launcher,
        pinned=pinned,
    )


def _extract_mcp_entries(cfg_map: dict[str, object], rel_file: str) -> list[McpServerEntry]:
    entries: list[McpServerEntry] = []
    for top_key in ("mcpServers", "mcp_servers", "servers", "mcp"):
        container = cfg_map.get(top_key)
        if isinstance(container, dict):
            for srv_name, srv_cfg in container.items():
                if isinstance(srv_cfg, dict):
                    entries.append(_entry_from_mcp_dict(str(srv_name), srv_cfg, rel_file))
        elif isinstance(container, list):
            for item in container:
                if isinstance(item, dict):
                    entries.append(_entry_from_mcp_dict(str(item.get("name", "unnamed")), item, rel_file))
    return entries


def _python_string(value: ast.expr | None, bindings: dict[ast.Name, str]) -> str | None:
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value
    return bindings.get(value) if isinstance(value, ast.Name) else None


def _python_bindings(tree: ast.Module) -> dict[ast.Name, str]:
    """Resolve literal names at their use sites within straight-line statements."""
    resolved: dict[ast.Name, str] = {}
    for owner in ast.walk(tree):
        for field_name, block in ast.iter_fields(owner):
            if field_name not in ("body", "orelse", "finalbody") or not isinstance(block, list):
                continue
            # A new function, branch or handler gets its own bindings. Never
            # carry a guess across control flow or into a shadowing scope.
            names: dict[str, str] = {}
            for stmt in block:
                if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
                    names.clear()
                    continue
                nodes = list(ast.walk(stmt))
                if any(isinstance(n, (ast.Lambda, ast.comprehension, ast.NamedExpr)) for n in nodes):
                    names.clear()
                    continue
                for node in nodes:
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in names:
                        resolved[node] = names[node.id]
                if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    continue
                value = _python_string(stmt.value, resolved)
                for node in nodes:
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        names.pop(node.id, None)
                if value is not None:
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for target in targets:
                        if isinstance(target, ast.Name) and not is_rule_table_name(target.id):
                            names[target.id] = value
    return resolved


def build_inventory(
    target_files: Iterable[Path],
    root_dir: Path | None = None,
    *,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
    sources: dict[Path, str] | None = None,
) -> InventoryReport:
    """Build a deterministic offline AI-BOM across target files."""
    # A staged file may be absent or replaced by a link in the working tree.
    files_list = sorted(
        {Path(os.path.abspath(item)) if sources is not None else item.resolve() for item in target_files},
        key=lambda item: item.as_posix(),
    )
    root = root_dir.resolve() if root_dir else Path.cwd()
    reference_date = reference_date or datetime.now(timezone.utc).date()
    model_locs: dict[str, set[str]] = {}
    endpoint_locs: dict[str, set[str]] = {}
    mcp_entries: list[McpServerEntry] = []
    skills: list[str] = []
    harnesses: set[str] = set()

    def tracked(value: str) -> bool:
        return is_known_model_id(value) or (
            bool(extra_retirements) and match_retired_model(value, extra_retirements, reference_date) is not None
        )

    def record_model(raw_val: str, rel_file: str, line_no: int) -> None:
        cleaned = raw_val.strip()
        if not cleaned:
            return
        if not tracked(cleaned):
            if "/" not in cleaned or cleaned.lower().startswith("ft:"):
                return
            cleaned = cleaned.split("/", 1)[1].strip()
            if not tracked(cleaned):
                return
        model_locs.setdefault(cleaned, set()).add(f"{rel_file}:{line_no}")

    for abs_item in files_list:
        rel_file = portable_path(abs_item.as_posix(), root)
        h_name = detect_harness_name(abs_item)
        if h_name is not None:
            harnesses.add(h_name)
        if is_harness_target(abs_item) and (abs_item.suffix.lower() in ('.md', '.mdc') or abs_item.name.lower() in ('.clinerules', '.windsurfrules', '.roorules')):
            skills.append(rel_file)
        raw_src = sources[abs_item] if sources is not None else abs_item.read_text(encoding="utf-8-sig", errors="replace")
        ext = abs_item.suffix.lower()

        if ext == ".py":
            try:
                tree = ast.parse(raw_src)
            except SyntaxError:
                continue
            skip_ids: set[int] = set()
            for top in tree.body:
                if isinstance(top, ast.Assign) and any(isinstance(t, ast.Name) and is_rule_table_name(t.id) for t in top.targets):
                    for sub in ast.walk(top.value):
                        skip_ids.add(id(sub))
                elif isinstance(top, ast.AnnAssign) and isinstance(top.target, ast.Name) and is_rule_table_name(top.target.id) and top.value is not None:
                    for sub in ast.walk(top.value):
                        skip_ids.add(id(sub))
            bindings_py = _python_bindings(tree)
            for node in ast.walk(tree):
                if id(node) in skip_ids:
                    continue
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "model" and (value := _python_string(kw.value, bindings_py)) is not None:
                            record_model(value, rel_file, kw.value.lineno)
                elif isinstance(node, ast.Dict):
                    for k_n, v_n in zip(node.keys, node.values):
                        if isinstance(k_n, ast.Constant) and k_n.value == "model":
                            value = _python_string(v_n, bindings_py)
                            if value is not None:
                                record_model(value, rel_file, v_n.lineno)
                elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if any(isinstance(t, ast.Name) and "model" in t.id.lower() for t in node.targets):
                        record_model(node.value.value, rel_file, node.lineno)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and "model" in node.target.id.lower():
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        record_model(node.value.value, rel_file, node.value.lineno)
            for ep, line in python_routes(tree):
                endpoint_locs.setdefault(ep, set()).add(f"{rel_file}:{line}")
        elif ext in _CLIKE_LANG_MAP:
            lang = _CLIKE_LANG_MAP[ext]
            tokens = tokenize_clike(raw_src, lang=lang)
            bindings = index_bindings(tokens)
            for obj in index_objects(tokens, lang).values():
                for field_name in ("model", "Model"):
                    index = obj.fields.get(field_name)
                    if index is not None and index < obj.end:
                        bound = bindings.get(index, index)
                        if bound >= 0 and tokens[bound].kind == "STR":
                            record_model(tokens[bound].str_value, rel_file, tokens[index].line)
            for idx, tok in enumerate(tokens):
                if tok.kind == "STR":
                    endpoint = retired_route(tok.str_value)
                    if endpoint is not None and (not idx or tokens[idx - 1].value not in ("==", "!=", "===", "!==")):
                        endpoint_locs.setdefault(endpoint, set()).add(f"{rel_file}:{tok.line}")
                    if idx >= 2 and tokens[idx - 1].value in ("=", ":=") and "model" in tokens[idx - 2].value.lower():
                        record_model(tok.str_value, rel_file, tok.line)
        elif is_manifest_target(abs_item) or is_harness_target(abs_item):
            low_name = abs_item.name.lower()
            if low_name.endswith((".md", ".mdc")):
                skills.append(rel_file)
                continue
            parsed: object = None
            locations: dict[str, int] = {}
            if low_name.endswith(".json"):
                try:
                    parsed = json.loads(raw_src)
                except json.JSONDecodeError:
                    continue
            elif low_name.endswith(".toml"):
                doc = parse_toml(raw_src)
                parsed, locations = doc.data, doc.lines
            elif low_name.endswith((".yml", ".yaml")):
                doc_y = parse_yaml_lite(raw_src)
                parsed, locations = doc_y.data, doc_y.lines
            if isinstance(parsed, dict):
                mcp_entries.extend(_extract_mcp_entries(parsed, rel_file))
                for value, line in configured_models(parsed, raw_src.splitlines(), locations):
                    record_model(value, rel_file, line)

    model_rows: list[ModelUsage] = []
    earliest_break: dict[str, object] | None = None
    earliest_days: int | None = None

    for model_id in sorted(model_locs.keys()):
        ft_base = extract_finetune_base_model(model_id)
        hit = match_retired_model(model_id, extra_retirements=extra_retirements, reference_date=reference_date)
        if hit is not None:
            _key, sunset_iso, status, repl_info, _sev, delta_days = hit
            replacement = repl_info.split(" (", 1)[0]
            if earliest_days is None or delta_days < earliest_days:
                earliest_days = delta_days
                earliest_break = {
                    "model_id": model_id,
                    "status": status,
                    "sunset_date": sunset_iso,
                    "days_remaining": delta_days,
                }
        else:
            sunset_iso = None
            status = "active"
            delta_days = None
            replacement = None

        model_rows.append(ModelUsage(
            model_id=model_id,
            provider=infer_model_provider(model_id),
            is_fine_tune=ft_base is not None,
            base_model=ft_base,
            status=status,
            sunset_date=sunset_iso,
            days_remaining=delta_days,
            replacement=replacement,
            locations=tuple(sorted(model_locs[model_id])),
        ))

    endpoint_rows: list[dict[str, object]] = []
    for ep in sorted(endpoint_locs.keys()):
        ep_date, ep_msg = RETIRED_API_ENDPOINTS[ep]
        status, _sev, delta_days = resolve_retirement_status(ep_date, reference_date)
        if earliest_days is None or delta_days < earliest_days:
            earliest_days = delta_days
            earliest_break = {
                "endpoint": ep,
                "status": status,
                "sunset_date": ep_date,
                "days_remaining": delta_days,
            }
        endpoint_rows.append({
            "endpoint": ep,
            "status": status,
            "sunset_date": ep_date,
            "days_remaining": delta_days,
            "remediation": ep_msg,
            "locations": sorted(endpoint_locs[ep]),
        })

    mcp_entries.sort(key=lambda e: (e.source_file, e.name))
    return InventoryReport(
        files_scanned=len(files_list),
        models=model_rows,
        endpoints=endpoint_rows,
        mcp_servers=mcp_entries,
        agent_skills=sorted(set(skills)),
        agent_harnesses=sorted(harnesses),
        earliest_breakage=earliest_break,
        reference_date=reference_date.isoformat(),
    )


def format_inventory_markdown(inv: InventoryReport) -> str:
    """Format an AI-BOM inventory as a concise Markdown summary."""
    lines = [
        "# AI-BOM Inventory (agent-preflight)",
        "",
        f"Scanned **{inv.files_scanned}** file(s).",
        f"**Detected harnesses:** {', '.join(inv.agent_harnesses)}" if inv.agent_harnesses else "**Detected harnesses:** none",
    ]
    if inv.reference_date:
        lines.append(f"Policy date **{inv.reference_date}**")
    if inv.earliest_breakage is not None:
        target_name = inv.earliest_breakage.get("model_id") or inv.earliest_breakage.get("endpoint")
        lines.append(
            f"**Earliest breakage:** `{markdown_cell(target_name)}` — `{inv.earliest_breakage['status']}` "
            f"({inv.earliest_breakage['sunset_date']}, {inv.earliest_breakage['days_remaining']}d)"
        )
    lines.append("")
    schedule: list[tuple[str, str, str, tuple[str, ...]]] = [
        (model.sunset_date, model.model_id, model.replacement or "-", model.locations)
        for model in inv.models if model.sunset_date
    ]
    for endpoint in inv.endpoints:
        locations = endpoint.get("locations")
        schedule.append((
            str(endpoint["sunset_date"]), str(endpoint["endpoint"]), str(endpoint["remediation"]),
            tuple(str(loc) for loc in locations) if isinstance(locations, list) else (),
        ))
    if schedule:
        lines.extend([
            "## Migration schedule", "",
            "| Sunset | Model or endpoint | Suggested change | Locations |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for sunset, name, change, locs in sorted(schedule):
            sources = ", ".join(f"`{markdown_cell(loc)}`" for loc in locs)
            lines.append(f"| {sunset} | `{markdown_cell(name)}` | {markdown_cell(change)} | {sources} |")
        lines.append("")
    if inv.models:
        lines.extend([
            "## Models",
            "",
            "| Model | Provider | Status | Sunset | Days | Replacement |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for row in inv.models:
            days_txt = str(row.days_remaining) if row.days_remaining is not None else "-"
            lines.append(
                f"| `{markdown_cell(row.model_id)}` | {row.provider} | `{row.status}` | "
                f"{row.sunset_date or '-'} | {days_txt} | `{markdown_cell(row.replacement or '-')}` |"
            )
        lines.append("")
    if inv.endpoints:
        lines.extend([
            "## Retired Endpoints",
            "",
            "| Endpoint | Status | Sunset | Locations |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ep in inv.endpoints:
            endpoint_locations = ep["locations"]
            loc_count = len(endpoint_locations) if isinstance(endpoint_locations, list) else 0
            lines.append(f"| `{ep['endpoint']}` | `{ep['status']}` | {ep['sunset_date']} | {loc_count} |")
        lines.append("")
    if inv.mcp_servers:
        lines.extend([
            "## MCP Servers",
            "",
            "| Server | Transport | Launcher | Pinned | Config |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for srv in inv.mcp_servers:
            pin_txt = "-" if srv.pinned is None else ("yes" if srv.pinned else "no")
            lines.append(f"| `{markdown_cell(srv.name)}` | `{markdown_cell(srv.transport)}` | `{markdown_cell(srv.launcher)}` | {pin_txt} | `{markdown_cell(srv.source_file)}` |")
        lines.append("")
    if inv.agent_skills:
        lines.append("## Agent Skills & Instruction Files")
        lines.append("")
        for sk in inv.agent_skills:
            lines.append(f"- `{markdown_cell(sk)}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
