from __future__ import annotations

import json
from pathlib import Path

from agent_preflight.manifest_scanner import (
    MCP_PACKAGE_ADVISORIES,
    check_mcp_package_advisories,
    scan_manifest_source,
    scan_mcp_dependency_manifest,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_dec29_mcp_package_advisories_table() -> None:
    assert "CVE-2026-161558" in {v[0] for v in MCP_PACKAGE_ADVISORIES.values()}
    assert "CVE-2026-161559" in {v[0] for v in MCP_PACKAGE_ADVISORIES.values()}
    assert "CVE-2026-125271" in {v[0] for v in MCP_PACKAGE_ADVISORIES.values()}

    g_hit = check_mcp_package_advisories("@gongrzhe/server-gmail-autoauth-mcp", "1.1.11")
    assert g_hit is not None and g_hit[0] == "CVE-2026-161558"
    assert check_mcp_package_advisories("@gongrzhe/server-gmail-autoauth-mcp", "1.1.12") is None

    godot_hit = check_mcp_package_advisories("godot-mcp", "0.1.1")
    assert godot_hit is not None and godot_hit[0] == "CVE-2026-161559"
    assert check_mcp_package_advisories("godot-mcp", "0.1.2") is None

    aws_hit = check_mcp_package_advisories("awslabs.aws-api-mcp-server", "1.5.0")
    assert aws_hit is not None and aws_hit[0] == "CVE-2026-125271"
    assert check_mcp_package_advisories("awslabs.aws-api-mcp-server", "1.5.1") is None

    pkg_hits = scan_mcp_dependency_manifest(
        json.dumps({"dependencies": {"@gongrzhe/server-gmail-autoauth-mcp": "1.1.10", "godot-mcp": "^0.1.0"}}),
        "package.json",
    )
    assert {h.rule_id for h in pkg_hits} == {"APF306"}
    assert len(pkg_hits) == 2

    uvx_hits = scan_manifest_source(
        json.dumps({"mcpServers": {"aws": {"command": "uvx", "args": ["awslabs.aws-api-mcp-server==1.4.0"]}}}),
        ".mcp.json",
    )
    assert any(h.rule_id == "APF306" and "CVE-2026-125271" in h.message for h in uvx_hits)


def test_claude_sandbox_disabled_and_marketplace_link() -> None:
    bad = scan_manifest_source(json.dumps({"sandbox": {"enabled": False}}), ".claude/settings.json")
    assert len(bad) == 1 and bad[0].rule_id == "APF307" and bad[0].severity.value == "error"

    good = scan_manifest_source(json.dumps({"sandbox": {"enabled": True}}), ".claude/settings.json")
    assert good == []

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "https://github.com/marketplace/actions/agent-preflight-security-gate" in readme
