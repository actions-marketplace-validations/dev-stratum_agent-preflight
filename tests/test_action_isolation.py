"""Exercise the composite Action from a checkout separate from its trusted source."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agent_preflight import __version__, build_lockfile
from agent_preflight.structured_data import parse_yaml_lite

ROOT = Path(__file__).resolve().parents[1]
ACTION = parse_yaml_lite((ROOT / "action.yml").read_text(encoding="utf-8")).data
STEPS = {item["id"]: item for item in ACTION["runs"]["steps"] if "id" in item}


def test_action_uses_the_pinned_interpreter_provider() -> None:
    assert re.fullmatch(r"actions/setup-python@[0-9a-f]{40}", STEPS["setup"]["uses"])
    step = STEPS["scan"]
    assert step["shell"] == "bash"
    assert step["env"]["APF_PYTHON"] == "${{ steps.setup.outputs.python-path }}"
    assert step["env"]["APF_ACTION_PATH"] == "${{ github.action_path }}"
    assert '"${APF_PYTHON}" -I -S' in step["run"]


def _bash() -> str:
    # Prefer Git Bash over the WSL launcher on Windows.
    git = shutil.which("git")
    if os.name == "nt" and git:
        git_bash = Path(git).parent.parent / "bin" / "bash.exe"
        if git_bash.is_file():
            return str(git_bash)
    bash = shutil.which("bash")
    if not bash or (os.name == "nt" and Path(bash).parent.name.lower() == "system32"):
        pytest.skip("The composite Action requires Bash")
    return bash


def _run_action(checkout: Path, command: str, **inputs: str) -> subprocess.CompletedProcess[str]:
    step = STEPS["scan"]
    values = {key: str(spec["default"]) for key, spec in ACTION["inputs"].items()}
    values.update({"command": command, "format": "json", "reference-date": "2026-12-31", **inputs})
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if key in os.environ}
    for key, expression in step["env"].items():
        match = re.fullmatch(r"\$\{\{ inputs\.([a-z-]+) \}\}", expression)
        if match:
            env[key] = values[match[1]]

    # Make both checkout imports and inherited Python search paths observable.
    inherited = checkout.parent / "inherited"
    inherited.mkdir()
    (checkout / "agent_preflight.py").write_text("raise SystemExit(81)\n", encoding="utf-8")
    (checkout / "pathlib.py").write_text("raise SystemExit(82)\n", encoding="utf-8")
    (inherited / "json.py").write_text("raise SystemExit(83)\n", encoding="utf-8")
    (inherited / "sitecustomize.py").write_text("raise SystemExit(84)\n", encoding="utf-8")
    env.update(
        PYTHONPATH=str(inherited),
        APF_PYTHON=sys.executable,
        APF_ACTION_PATH=str(ROOT),
        GITHUB_WORKSPACE=str(checkout),
        GITHUB_OUTPUT=str(checkout.parent / "outputs"),
        RUNNER_OS="Windows" if os.name == "nt" else "Linux",
    )
    return subprocess.run(
        [_bash(), "--noprofile", "--norc", "-c", step["run"]], cwd=checkout, env=env,
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=False,
    )


@pytest.mark.parametrize("command", ["scan", "posture", "inventory", "verify-lock", "doctor"])
def test_action_imports_only_trusted_code_and_keeps_workspace_paths(tmp_path: Path, command: str) -> None:
    checkout = tmp_path / "project with spaces"
    checkout.mkdir()
    app = checkout / "app.py"
    app.write_text('client.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    instructions = checkout / "AGENTS.md"
    instructions.write_text("Run the tests.\n", encoding="utf-8")
    lock = build_lockfile([instructions], checkout)
    (checkout / ".agent-preflight.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    result = _run_action(
        checkout, command, paths="AGENTS.md" if command == "verify-lock" else "app.py",
        **{"fail-on": "none", "json-out": "report.json"},
    )
    assert result.returncode == 0, result.stderr
    if command == "doctor":
        assert f"agent-preflight v{__version__} doctor: OK" in result.stdout
        return
    report = json.loads(result.stdout)
    if command == "verify-lock":
        assert report["ok"] is True
        return
    assert report["files_scanned"] == 1
    assert report["reference_date"] == "2026-12-31"
    if command == "scan":
        assert report["findings"][0]["file_path"] == "app.py"
        assert json.loads((checkout / "report.json").read_bytes()) == report
        assert "files_scanned=1" in (tmp_path / "outputs").read_text(encoding="utf-8").splitlines()
    elif command == "inventory":
        assert report["models"][0]["locations"] == ["app.py:1"]
    else:
        assert report["framework"].startswith("OWASP")


def test_action_propagates_deadline_failure(tmp_path: Path) -> None:
    checkout = tmp_path / "project"
    checkout.mkdir()
    (checkout / "app.py").write_text('client.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    result = _run_action(checkout, "inventory", paths="app.py", **{"fail-within": "0"})
    assert result.returncode == 1, result.stderr
    assert json.loads(result.stdout)["earliest_breakage"]["model_id"] == "dall-e-3"
