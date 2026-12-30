from __future__ import annotations

import json
from pathlib import Path

from agent_preflight.cli import main
from agent_preflight.rules import is_non_production_path


def test_is_non_production_path_segments_and_suffixes() -> None:
    assert is_non_production_path("tests/test_foo.py") is True
    assert is_non_production_path("crates/core/benches/run.rs") is True
    assert is_non_production_path("examples/demo.ts") is True
    assert is_non_production_path("src/foo_test.go") is True
    assert is_non_production_path("src/widget.test.ts") is True
    assert is_non_production_path("src/app.py") is False
    assert is_non_production_path("src/lib.rs") is False
    assert is_non_production_path("package.json") is False


def test_cli_filters_test_noise_by_default_and_strict_paths_restores(tmp_path: Path, monkeypatch: object) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    rs_test = tests_dir / "helper.rs"
    rs_test.write_text("pub fn demo(v: Option<i32>) -> i32 { v.unwrap() }\n", encoding="utf-8")

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    rs_prod = src_dir / "lib.rs"
    rs_prod.write_text("pub fn prod(v: Option<i32>) -> i32 { v.unwrap() }\n", encoding="utf-8")

    # Fake token inside tests/ is softened to NOTE in default mode, ERROR under --strict-paths.
    fake_pat = "ghp_" + ("0" * 36)
    py_test = tests_dir / "test_fixture.py"
    py_test.write_text(f'TOKEN = "{fake_pat}"\n', encoding="utf-8")

    # CVE-2026-160880 in examples/ must ALWAYS fail even in default mode.
    ex_dir = tmp_path / "examples"
    ex_dir.mkdir()
    ex_pkg = ex_dir / "package.json"
    ex_pkg.write_text(json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "1.30.0"}}), encoding="utf-8")

    monkeypatch.chdir(tmp_path)  # type: ignore[attr-defined]
    assert main(["--no-config", "--fail-on", "warning", str(rs_test)]) == 0
    assert main(["--no-config", "--strict-paths", "--fail-on", "warning", str(rs_test)]) == 1
    assert main(["--no-config", "--fail-on", "warning", str(rs_prod)]) == 1
    assert main(["--no-config", "--fail-on", "warning", str(py_test)]) == 0
    assert main(["--no-config", "--strict-paths", "--fail-on", "error", str(py_test)]) == 1
    assert main(["--no-config", "--fail-on", "error", str(ex_pkg)]) == 1
