"""Offline consistency checks for release metadata, the composite action and CI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agent_preflight import SUPPORTED_HARNESSES, __version__
from agent_preflight.cli import main
from agent_preflight.structured_data import parse_toml, parse_yaml_lite

ROOT = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_release_version_and_dependency_contract() -> None:
    python = parse_toml(_read("pyproject.toml")).data["project"]
    rust = parse_toml(_read("sdks/rust/Cargo.toml")).data
    typescript = json.loads(_read("sdks/typescript/package.json"))
    assert python["version"] == typescript["version"] == rust["package"]["version"] == __version__
    assert python["dependencies"] == [] and python["requires-python"] == ">=3.10"
    assert not rust.get("dependencies") and not typescript.get("dependencies")
    assert typescript["private"] is True and "require " not in _read("sdks/go/go.mod")
    latest = re.search(r"^## \[([^\]]+)\]", _read("CHANGELOG.md"), re.MULTILINE)
    assert latest and latest.group(1) == __version__
    assert len(set(SUPPORTED_HARNESSES)) == 13


def test_action_forwards_each_input_and_exposes_real_scan_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    raw = _read("action.yml")
    action = parse_yaml_lite(raw).data
    inputs = action["inputs"]
    assert set(inputs) == set(re.findall(r"\$\{\{ inputs\.([a-z-]+) \}\}", raw))
    assert inputs["command"]["default"] == "scan"
    assert inputs["format"]["default"] == "github"
    for option in ("reference-date", "strict-paths", "production-only", "fail-within", "fail-below"):
        assert option in inputs and '"--' + option + '"' in raw
    monkeypatch.chdir(tmp_path)
    Path("clean.py").write_text("n = 1\n", encoding="utf-8")
    assert main([
        "--format", "github", "--no-config", "--reference-date", "", "--github-output", "outputs",
        "--strict-paths", "--verify-codex-schema", "--", ".",
    ]) == 0
    assert capsys.readouterr().out == ""
    outputs = dict(line.split("=", 1) for line in Path("outputs").read_text(encoding="utf-8").splitlines())
    assert {key.replace("_", "-") for key in outputs} == set(action["outputs"])
    for key in outputs:
        expected = "${{ steps.scan.outputs." + key + " }}"
        assert action["outputs"][key.replace("_", "-")]["value"] == expected
    assert outputs["files_scanned"] == "1" and outputs["suppressed_count"] == "0"


def test_ci_and_release_check_the_reviewed_lock() -> None:
    for name in ("tests", "release"):
        workflow = _read(".github/workflows/" + name + ".yml")
        assert "python -m agent_preflight verify-lock ." in workflow
        assert "--strict-paths --fail-on note" in workflow
    hooks = parse_yaml_lite(_read(".pre-commit-hooks.yaml")).data
    staged = next(hook for hook in hooks if hook["id"] == "agent-preflight-staged")
    assert staged["entry"] == "agent-preflight --staged"
    assert staged["pass_filenames"] is False and staged["require_serial"] is True


def test_published_assets_are_rebuilt_from_the_same_inputs_with_read_only_access() -> None:
    release = _read(".github/workflows/release.yml")
    verify = _read(".github/workflows/verify-release.yml")
    publisher = parse_yaml_lite(release).data
    verifier = parse_yaml_lite(verify).data
    assert publisher["permissions"] == verifier["permissions"] == {"contents": "read"}
    assert publisher["jobs"]["publish-release"]["permissions"] == {"contents": "write"}
    assert publisher["jobs"]["verify-published"] == {
        "needs": "publish-release",
        "uses": "./.github/workflows/verify-release.yml",
    }
    assert "workflow_call" in verifier["on"] and "workflow_dispatch" in verifier["on"]
    assert "permissions" not in verifier["jobs"]["verify-assets"]
    assert "gh release create" not in verify and "gh release upload" not in verify

    def report_commands(workflow: str) -> list[str]:
        return [line.strip() for line in workflow.splitlines() if '--reference-date "${REFERENCE_DATE}"' in line]

    commands = report_commands(release)
    assert len(commands) == 2 and commands == report_commands(verify)
    for workflow in (release, verify):
        assert 'REFERENCE_DATE="$(git log -1 --format=%cs HEAD)"' in workflow
        assert 'python -I -S scripts/build_zipapp.py --output-dir "${ASSET_DIR}"' in workflow
        assert "sha256sum aibom.cdx.json owasp-asi-scorecard.md >> SHA256SUMS.txt" in workflow
    assert 'python -I -S "${ASSET_DIR}/agent-preflight.pyz" demo' in release
    assert 'python -I -S "${ASSET_DIR}/agent-preflight.pyz" doctor' in release
    names = {"agent-preflight.pyz", "aibom.cdx.json", "owasp-asi-scorecard.md", "SHA256SUMS.txt"}
    assert set(re.findall(r'"\${ASSET_DIR}/([\w.-]+)"', release.split("gh release create")[1])) == names
    assert set(re.findall(r"--pattern ([\w.-]+)", verify)) == names
    assert verify.index('cmp "$file"') < verify.index("sha256sum --strict --check SHA256SUMS.txt")


def test_ci_and_published_release_smoke_the_requested_revision() -> None:
    ci = parse_yaml_lite(_read(".github/workflows/tests.yml")).data["jobs"]["action-smoke-macos"]
    audit = parse_yaml_lite(_read(".github/workflows/verify-release.yml")).data["jobs"]["smoke-published-action"]
    assert ci["uses"] == audit["uses"] == "./.github/workflows/smoke-macos.yml"
    assert ci["with"]["revision"] == "${{ github.sha }}"
    assert audit["needs"] == "verify-assets"
    assert audit["with"]["revision"] == "${{ needs.verify-assets.outputs.revision }}"
    smoke = parse_yaml_lite(_read(".github/workflows/smoke-macos.yml")).data
    assert smoke["permissions"] == {"contents": "read"}
    job = smoke["jobs"]["smoke"]
    assert job["runs-on"] == "macos-latest"
    assert job["steps"][0]["with"]["ref"] == "${{ inputs.revision }}"
    assert job["steps"][1]["uses"] == "./"
    assert job["steps"][1]["with"]["strict-paths"] == "true"


def test_release_notes_and_public_references_match_the_tag() -> None:
    changelog = _read("CHANGELOG.md")
    tag = "v" + __version__
    sections = re.split(r"^## \[", changelog, flags=re.MULTILINE)
    current = [section for section in sections if section.startswith(__version__ + "]")]
    assert len(current) == 1
    header, _, body = current[0].partition("\n")
    assert re.fullmatch(re.escape(__version__) + r"\] - \d{4}-\d{2}-\d{2}", header)
    heading, _, notes = body.strip().partition("\n")
    assert heading.startswith("### ") and heading[4:].strip() and notes.strip()
    assert "@" + tag in notes and "SHA256SUMS.txt" in notes
    assert "releases/tag/" + tag in _read("README.md")
    assert "releases/download/" + tag + "/agent-preflight.pyz" in _read("README.md")
    assert "rev: " + tag in _read("docs/usage.md")
    workflow = _read(".github/workflows/release.yml")
    assert "release_title.txt" in workflow and "release_notes.md" in workflow


def test_action_and_cli_save_complete_reports_in_ci() -> None:
    action = _read("action.yml")
    assert 'ARGS+=("--json-out" "${APF_JSON_OUT}")' in action
    assert 'json-out: "smoke.json"' in _read(".github/workflows/tests.yml")
    assert parse_yaml_lite(action).data["inputs"]["json-out"]["default"] == ""
