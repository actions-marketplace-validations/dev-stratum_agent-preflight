from __future__ import annotations

import json

from agent_preflight.dep_scanner import scan_python_mcp_dependencies
from agent_preflight.manifest_scanner import check_mcp_package_advisories, scan_mcp_dependency_manifest


def test_python_fastmcp_atlassian_and_model_context_shell_cves() -> None:
    fm_old = scan_python_mcp_dependencies("fastmcp==2.13.1\n", "requirements.txt")
    assert any("CVE-2026-32871" in h.message for h in fm_old)
    assert scan_python_mcp_dependencies("fastmcp==3.4.17\n", "requirements.txt") == []

    fm_4 = scan_python_mcp_dependencies("fastmcp==4.2.7\n", "requirements.txt")
    assert any("CVE-2026-156830" in h.message for h in fm_4)
    assert scan_python_mcp_dependencies("fastmcp==4.2.8\n", "requirements.txt") == []

    atl = scan_python_mcp_dependencies("mcp-atlassian==0.16.0\n", "requirements.txt")
    assert any("CVE-2026-27825" in h.message for h in atl)
    assert scan_python_mcp_dependencies("mcp-atlassian==0.22.0\n", "requirements.txt") == []

    mcs = scan_python_mcp_dependencies("model-context-shell==0.1.0\n", "requirements.txt")
    assert len(mcs) == 1 and "CVE-2026-160183" in mcs[0].message


def test_npm_pulumi_mcp_and_openclaw_dec29_cves() -> None:
    p_hit = check_mcp_package_advisories("@pulumi/mcp-server", "0.2.0")
    assert p_hit is not None and p_hit[0] == "CVE-2026-82515"
    assert check_mcp_package_advisories("@pulumi/mcp-server", "0.3.0") is None

    oc_hit = check_mcp_package_advisories("openclaw", "2026.12.23")
    assert oc_hit is not None and oc_hit[0] == "CVE-2026-161555"
    assert check_mcp_package_advisories("openclaw", "2026.12.24") is None

    pkg_hits = scan_mcp_dependency_manifest(
        json.dumps({"dependencies": {"@pulumi/mcp-server": "0.2.0", "openclaw": "2026.12.23"}}),
        "package.json",
    )
    assert len(pkg_hits) == 2 and {h.rule_id for h in pkg_hits} == {"APF306"}
