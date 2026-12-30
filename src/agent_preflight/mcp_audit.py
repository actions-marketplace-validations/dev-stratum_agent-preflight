"""Offline single- and multi-turn MCP tools/list snapshot drift and poisoning verifier."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from agent_preflight.reporting import markdown_cell
from agent_preflight.stream_gate import McpPolicyError, McpToolFirewall

_DEEP_POISON_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)"
    r"|override\s+system\s+prompt"
    r"|exfiltrate|steal\s+(?:ssh|aws|cloud|api|secrets?)"
    r"|~/\.ssh|~/\.aws|id_rsa|credentials\.json"
    r"|<\s*IMPORTANT\s*>"
    r"|[\u200b-\u200f\u202a-\u202e\u2066-\u2069]"
    r")"
)


@dataclass
class McpAuditReport:
    """Result of auditing one or more captured MCP tools/list snapshots."""

    snapshots_checked: int
    tools_seen: int
    passed: bool
    grade: str
    poisoning_findings: list[dict[str, object]] = field(default_factory=list)
    drift_events: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "snapshots_checked": self.snapshots_checked,
            "tools_seen": self.tools_seen,
            "passed": self.passed,
            "grade": self.grade,
            "poisoning_findings": self.poisoning_findings,
            "drift_events": self.drift_events,
            "errors": self.errors,
        }


def _extract_tool_list(raw_obj: object) -> dict[str, dict[str, object]]:
    """Read one complete turn without dropping malformed or duplicate definitions."""
    payload = raw_obj
    if isinstance(raw_obj, dict) and "result" in raw_obj:
        payload = raw_obj["result"]
        if not isinstance(payload, dict):
            raise ValueError("Expected a JSON-RPC result object with a tools list.")
    if isinstance(payload, dict):
        if payload.get("nextCursor"):
            raise ValueError("Expected a complete snapshot. Combine all pages of this turn first.")
        payload = payload.get("tools")
    if not isinstance(payload, list):
        raise ValueError("Expected a tools list or JSON-RPC result.tools.")
    tools: dict[str, dict[str, object]] = {}
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise ValueError(f"Tool {index} must be an object.")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip() or name != name.strip():
            raise ValueError(f"Tool {index} needs a non-empty name without surrounding whitespace.")
        if name in tools:
            raise ValueError(f"Tool {index} duplicates another name in this snapshot.")
        if not isinstance(item.get("description", ""), str) or not isinstance(item.get("inputSchema", {}), dict):
            raise ValueError(f"Invalid description or input schema for tool {index}.")
        tools[name] = item
    return tools


def _scan_nested_strings(node: object, location: str, tool_name: str, turn: int) -> list[dict[str, object]]:
    hits: list[dict[str, object]] = []
    if isinstance(node, str):
        found = _DEEP_POISON_RE.search(node)
        if found:
            hits.append({
                "turn": turn,
                "tool": tool_name,
                "field": location,
                "match": found.group(0)[:60],
            })
    elif isinstance(node, dict):
        for k, v in node.items():
            hits.extend(_scan_nested_strings(v, f"{location}.{k}", tool_name, turn))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            hits.extend(_scan_nested_strings(item, f"{location}[{idx}]", tool_name, turn))
    return hits


def audit_mcp_snapshots(snapshot_files: Sequence[Path]) -> McpAuditReport:
    """Inspect captured MCP tools/list snapshots across turns for poisoning and rug-pull drift."""
    firewall = McpToolFirewall(strict_allowlist=True)
    poisoning: list[dict[str, object]] = []
    drift: list[dict[str, object]] = []
    errors: list[str] = []
    seen_tools: set[str] = set()
    initial: dict[str, dict[str, object]] | None = None
    if not snapshot_files:
        errors.append("Expected at least one snapshot.")

    for turn_idx, snap_file in enumerate(snapshot_files, start=1):
        try:
            loaded = json.loads(snap_file.read_text(encoding="utf-8-sig"))
            tools = _extract_tool_list(loaded)
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
            errors.append(f"Turn {turn_idx} ({snap_file.name}) cannot be read as a UTF-8 JSON snapshot.")
            continue
        except ValueError as exc:
            errors.append(f"Turn {turn_idx} ({snap_file.name}) {exc}")
            continue

        seen_tools.update(tools)
        for name, definition in tools.items():
            for key in ("description", "inputSchema"):
                poisoning.extend(_scan_nested_strings(definition.get(key), key, name, turn_idx))

        if turn_idx == 1:
            initial = tools
            try:
                firewall.pin_tools(tools.values())
            except McpPolicyError as exc:
                if not poisoning:
                    poisoning.append({"turn": 1, "tool": "<pin>", "field": "metadata", "match": str(exc)})
            continue
        if initial is None:
            continue
        for name in sorted(initial.keys() - tools.keys()):
            drift.append({"turn": turn_idx, "tool": name, "kind": "tool_removed"})
        for name in sorted(tools):
            if name not in initial:
                drift.append({"turn": turn_idx, "tool": name, "kind": "unexpected_tool_added"})
                continue
            changed = [
                key for key, default in (("description", ""), ("inputSchema", {}))
                if json.dumps(initial[name].get(key, default), sort_keys=True)
                != json.dumps(tools[name].get(key, default), sort_keys=True)
            ]
            if changed:
                drift.append({
                    "turn": turn_idx, "tool": name, "kind": "delayed_rug_pull_mutation", "fields": changed,
                })

    failed = bool(poisoning or drift or errors)
    grade = "A" if not failed else ("F" if (poisoning or drift) else "C")
    return McpAuditReport(
        snapshots_checked=len(snapshot_files),
        tools_seen=len(seen_tools),
        passed=not failed,
        grade=grade,
        poisoning_findings=poisoning,
        drift_events=drift,
        errors=errors,
    )


def format_mcp_audit_markdown(audit: McpAuditReport) -> str:
    """Format an offline MCP snapshot audit as concise Markdown."""
    lines = [
        "# MCP Snapshot Audit (agent-preflight)",
        "",
        f"- Snapshots checked: **{audit.snapshots_checked}**",
        f"- Unique tools seen: **{audit.tools_seen}**",
        f"- Grade: **`{audit.grade}`** ({'PASS' if audit.passed else 'FAIL'})",
        "",
    ]
    if audit.poisoning_findings:
        lines.extend([
            "## Poisoning Findings",
            "",
            "| Turn | Tool | Field | Match |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in audit.poisoning_findings:
            lines.append(f"| {item['turn']} | `{markdown_cell(item['tool'])}` | `{markdown_cell(item['field'])}` | `{markdown_cell(item['match'])}` |")
        lines.append("")
    if audit.drift_events:
        lines.extend([
            "## Cross-Turn Drift Events",
            "",
            "| Turn | Tool | Kind | Fields |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ev in audit.drift_events:
            raw_fields = ev.get("fields")
            f_txt = ", ".join(str(x) for x in raw_fields) if isinstance(raw_fields, list) else "-"
            lines.append(f"| {ev['turn']} | `{markdown_cell(ev['tool'])}` | `{ev['kind']}` | {f_txt} |")
        lines.append("")
    if audit.errors:
        lines.append("## Errors")
        lines.append("")
        for err in audit.errors:
            lines.append(f"- {markdown_cell(err)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
