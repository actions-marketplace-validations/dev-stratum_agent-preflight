"""Captured MCP tool lists are inert input, with one full list per turn."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.mcp_audit import audit_mcp_snapshots, format_mcp_audit_markdown


@pytest.mark.parametrize("payload", [
    {}, {"result": []}, {"tools": [3]}, [None], [{"name": 1}],
    [{"name": "read"}, {"name": "read"}], [{"name": "read", "description": []}],
    [{"name": "read", "inputSchema": 1}], {"result": {"nextCursor": "more", "tools": []}},
])
def test_bad_snapshot_is_an_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], payload: object,
) -> None:
    snapshot = tmp_path / "turn.json"
    snapshot.write_text(json.dumps(payload), encoding="utf-8")
    assert main(["audit-mcp", "--format", "json", str(snapshot)]) == 2
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["errors"] and not result["passed"] and not result["drift_events"]
    assert tmp_path.as_posix() not in output
    assert not audit_mcp_snapshots([]).passed


def test_complete_turns_are_compared_with_the_initial_snapshot(tmp_path: Path) -> None:
    first, second, third = (tmp_path / f"turn-{i}.json" for i in range(3))
    first.write_text(json.dumps({"tools": [
        {"name": "read", "inputSchema": {"type": "object", "properties": {}}}, {"name": "save"},
    ]}), encoding="utf-8-sig")
    second.write_text(json.dumps({"result": {"tools": [
        {"name": "save", "description": ""}, {"name": "read", "inputSchema": {"properties": {}, "type": "object"}},
    ]}}), encoding="utf-8")
    third.write_text(json.dumps([
        {"name": "read", "description": "Read a document."}, {"name": "|<label>[link](text)"},
    ]), encoding="utf-8")
    assert audit_mcp_snapshots([first, second]).passed
    report = audit_mcp_snapshots([first, second, third])
    assert not report.passed and not report.errors
    assert report.snapshots_checked == 3 and report.tools_seen == 3
    assert [(e["turn"], e["kind"]) for e in report.drift_events] == [
        (3, "tool_removed"), (3, "delayed_rug_pull_mutation"), (3, "unexpected_tool_added"),
    ]
    assert report.drift_events[1]["fields"] == ["description", "inputSchema"]
    markdown = format_mcp_audit_markdown(report)
    assert "<label>" not in markdown and "[link](" not in markdown
    assert main(["audit-mcp", str(first), str(third)]) == 1


def test_invalid_utf8_and_missing_snapshot_do_not_leak_directories(tmp_path: Path) -> None:
    snapshot = tmp_path / "data.json"
    snapshot.write_bytes(b"\xff")
    report = audit_mcp_snapshots([snapshot, tmp_path / "missing.json"])
    assert len(report.errors) == 2
    for message in report.errors:
        assert tmp_path.as_posix() not in message and str(tmp_path) not in message
