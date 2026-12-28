from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.manifest_scanner import (
    check_vulnerable_mcp_ts_sdk,
    scan_manifest_source,
    scan_mcp_dependency_manifest,
)
from agent_preflight.models import TOOL_VERSION
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.stream_gate import StreamToolCallGate, StreamTruncationError

DEC_28_2026 = date(2026, 12, 28)


def test_cve_2026_160880_semver_bounds_and_manifests(tmp_path: Path) -> None:
    assert isinstance(TOOL_VERSION, str) and TOOL_VERSION.count(".") == 2
    for bad in ("1.10.0", "1.30.0", "^1.29.0", "~1.30.0", "2.0.0", "2.0.9"):
        vuln, _is_range = check_vulnerable_mcp_ts_sdk(bad)
        assert vuln is True, f"Expected vulnerable: {bad}"
    for safe in ("1.9.9", "1.30.1", "2.1.0", "^2.1.0", ">=1.30.1", "latest"):
        vuln, _is_range = check_vulnerable_mcp_ts_sdk(safe)
        assert vuln is False, f"Expected non-vulnerable: {safe}"

    bad_pkg = tmp_path / "package.json"
    bad_pkg.write_text(json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "1.30.0"}}), encoding="utf-8")
    hits = scan_mcp_dependency_manifest(bad_pkg.read_text(encoding="utf-8"), bad_pkg.as_posix())
    assert len(hits) == 1 and hits[0].rule_id == "APF306" and hits[0].severity.value == "error"
    assert "CVE-2026-160880" in hits[0].message
    assert main(["--no-config", "--fail-on", "error", str(bad_pkg)]) == 1

    range_hits = scan_mcp_dependency_manifest(
        json.dumps({"devDependencies": {"@modelcontextprotocol/sdk": "^1.29.0"}}),
        "package.json",
    )
    assert len(range_hits) == 1 and range_hits[0].severity.value == "warning"

    safe_hits = scan_mcp_dependency_manifest(
        json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "1.30.1"}}),
        "package.json",
    )
    assert safe_hits == []

    mcp_hits = scan_manifest_source(
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "@modelcontextprotocol/sdk@1.30.0"]}}}),
        ".mcp.json",
    )
    assert any(h.rule_id == "APF306" and "CVE-2026-160880" in h.message for h in mcp_hits)


def test_stream_gate_max_tool_calls_dos_cap() -> None:
    gate = StreamToolCallGate(max_tool_calls=2)
    gate.feed({"type": "response.output_item.added", "item_id": "a", "item": {"name": "f1"}})
    gate.feed({"type": "response.output_item.added", "item_id": "b", "item": {"name": "f2"}})
    with pytest.raises(StreamTruncationError):
        gate.feed({"type": "response.output_item.added", "item_id": "c", "item": {"name": "f3"}})


def test_anthropic_dec22_usage_cost_report_nullable_note() -> None:
    py_bad = 'import anthropic\nURL = "https://api.anthropic.com/v1/organizations/cost_report"\n'
    hits, _ = scan_python_source(py_bad, "cost.py", reference_date=DEC_28_2026)
    assert len(hits) == 1 and hits[0].rule_id == "APF009" and hits[0].severity.value == "note"

    py_other = 'URL = "https://api.example.com/v1/organizations/cost_report"\n'
    assert scan_python_source(py_other, "other.py", reference_date=DEC_28_2026)[0] == []

    ts_bad = 'const ep = "https://api.anthropic.com/v1/organizations/usage_report";'
    ts_hits, _ = scan_clike_source(ts_bad, "cost.ts", lang="js", reference_date=DEC_28_2026)
    assert len(ts_hits) == 1 and ts_hits[0].rule_id == "APF009" and ts_hits[0].severity.value == "note"
