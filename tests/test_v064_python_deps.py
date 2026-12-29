from __future__ import annotations

from pathlib import Path

from agent_preflight.cli import main
from agent_preflight.dep_scanner import is_python_dep_target, scan_python_mcp_dependencies
from agent_preflight.manifest_scanner import check_mcp_package_advisories


def test_python_dep_scanner_requirements_and_pyproject(tmp_path: Path) -> None:
    assert is_python_dep_target(Path("requirements.txt")) is True
    assert is_python_dep_target(Path("requirements-dev.txt")) is True
    assert is_python_dep_target(Path("pyproject.toml")) is True

    req_bad = "# comment\nmcp[cli]==1.28.0\n"
    hits = scan_python_mcp_dependencies(req_bad, "requirements.txt")
    assert len(hits) == 1 and hits[0].rule_id == "APF306" and hits[0].severity.value == "error"
    assert "CVE-2026-115563" in hits[0].message

    req_floor = "mcp>=1.10.0,<2.0.0\n"
    f_hits = scan_python_mcp_dependencies(req_floor, "requirements.txt")
    assert len(f_hits) == 1 and f_hits[0].severity.value == "warning"

    assert scan_python_mcp_dependencies("mcp>=1.30.0,<2.0.0\n", "requirements.txt") == []
    assert scan_python_mcp_dependencies("mcp>=2.2.0\n", "requirements.txt") == []

    pp = tmp_path / "pyproject.toml"
    pp.write_text('[project]\nname = "demo"\ndependencies = ["awslabs.aws-api-mcp-server==1.4.0"]\n', encoding="utf-8")
    assert main(["--no-config", "--fail-on", "error", str(pp)]) == 1

    # Actual npm scoped package name for CVE-2026-161559
    godot_scoped = check_mcp_package_advisories("@coding-solo/godot-mcp", "0.1.1")
    assert godot_scoped is not None and godot_scoped[0] == "CVE-2026-161559"
