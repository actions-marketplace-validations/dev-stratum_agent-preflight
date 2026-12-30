"""Project selection and lockfile invariants shared by scan and CI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_preflight.agent_lock import DEFAULT_LOCKFILE_NAME, build_lockfile
from agent_preflight.cli import main
from agent_preflight.project import load_project


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # A parent named skills must not turn ordinary project files into skill assets.
    root = tmp_path / "skills" / "package"
    root.mkdir(parents=True)
    (root / ".preflight.json").write_text("{}", encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def test_ignore_patterns_prune_trees_and_allow_file_overrides(project: Path) -> None:
    (project / ".gitignore").write_text("/generated/\ncache/\n*.local.py\n", encoding="utf-8")
    (project / ".preflightignore").write_text("!keep.local.py\n**/drop.py\n", encoding="utf-8")
    names = [
        "generated/skip.py", "src/generated/keep.py", "src/cache/test.py", "drop.py",
        "src/drop.py", "src/skip.local.py", "src/keep.local.py", "app.py", "node_modules/item.ts",
    ]
    for name in names:
        target = project / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x = 1\n", encoding="utf-8")
    cfg = load_project()
    expected = [project / name for name in ("app.py", "src/generated/keep.py", "src/keep.local.py")]
    assert cfg.targets([".", "app.py"]) == expected
    assert cfg.targets(["."], indexed={project / name for name in names}) == expected
    assert cfg.targets(["src/skip.local.py"]) == [project / "src/skip.local.py"]
    assert load_project(exclude="src").targets(["."]) == [project / "app.py"]


@pytest.mark.parametrize("bad", [
    "[]", "{", '{"disable":"APF001"}', '{"disable":["APF000"]}', '{"exclude":[1]}',
    '{"fail_on":"never"}', '{"custom_retirements":{"m":{"sunset":"2027-02-29"}}}',
    '{"custom_retirements":{"m":{"sunset":"2027-01-01","note":42}}}', '{"baseline":false}',
])
def test_invalid_policy_cannot_report_success(
    project: Path, capsys: pytest.CaptureFixture[str], bad: str,
) -> None:
    (project / ".preflight.json").write_text(bad, encoding="utf-8")
    assert main(["."]) == main(["inventory", "."]) == main(["posture", "."]) == 2
    assert "Traceback" not in capsys.readouterr().err
    assert main(["--no-config", "."]) == 0


def test_lock_is_portable_and_tracks_skills_and_config_drift(
    project: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    skills = project / ".codex" / "skills" / "review"
    skills.mkdir(parents=True)
    for name in ("SKILL.md", "notes.md", "data.json", "run.sh", "task.py"):
        (skills / name).write_bytes(b"{}\r\n")
    (project / "plain.py").write_bytes(b"")
    (project / "README.md").write_bytes(b"")
    assert main(["lock", "."]) == 0
    lockfile = project / DEFAULT_LOCKFILE_NAME
    original = lockfile.read_bytes()
    assert b"\r" not in original
    assert list(json.loads(original)["entries"]) == sorted(p.relative_to(project).as_posix() for p in skills.iterdir())
    (skills / "run.sh").write_bytes(b"{}\n")
    assert main(["lock", "."]) == main(["verify-lock", "."]) == 0
    assert lockfile.read_bytes() == original
    capsys.readouterr()
    (skills / "notes.md").unlink()
    (skills / "data.json").write_bytes(b"[]\n")
    (project / "AGENTS.md").write_bytes(b"# Project\n")
    assert main(["verify-lock", "--format", "json", "--", "."]) == 1
    drift = json.loads(capsys.readouterr().out)
    assert drift == {
        "ok": False, "added": ["AGENTS.md"], "removed": [".codex/skills/review/notes.md"],
        "modified": [".codex/skills/review/data.json"],
    }


def test_lockfile_requires_valid_structure_even_for_empty_projects(
    project: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    target = project / DEFAULT_LOCKFILE_NAME
    valid = build_lockfile([], project)
    digest = "sha256:" + "0" * 64
    assert main(["verify-lock", "."]) == 2
    for bad in (
        {}, [], dict(valid, algorithm="unknown"), dict(valid, schemaVersion=1),
        dict(valid, entries=[]), dict(valid, entries={"a": "broken"}),
        dict(valid, entries={"../a": digest}), dict(valid, entries={"a//b": digest}),
        dict(valid, entries={"a\\b": digest}), dict(valid, entries={"a/./b": digest}),
    ):
        target.write_text(json.dumps(bad), encoding="utf-8")
        assert main(["verify-lock", "."]) == 2
    errors = capsys.readouterr().err
    assert "Traceback" not in errors and project.as_posix() not in errors and str(project) not in errors
    target.write_text(json.dumps(valid), encoding="utf-8-sig")
    assert main(["verify-lock", "."]) == 0
