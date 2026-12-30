"""Git-backed inputs under partial staging and nested project roots."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from agent_preflight.cli import _parse_unified_diff_hunks, main


def _git(*args: str) -> None:
    subprocess.run(["git", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    _git("init")
    _git("config", "user.name", "dev-stratum")
    _git("config", "user.email", "335769801+dev-stratum@users.noreply.github.com")
    _git("config", "core.autocrlf", "false")
    _git("config", "commit.gpgsign", "false")
    return tmp_path


def test_partial_staging_reads_the_index_including_inventory(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    name = "lib with spaces/π_client.py"
    file = repo / name
    file.parent.mkdir()
    file.write_text('c.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    _git("add", ".")
    file.write_text('c.responses.create(model="gpt-6.3-astra", input=[])\n', encoding="utf-8")
    assert main(["--staged", "--format", "json", "--bundle-out", "reports", "."]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["files_scanned"] == 1
    assert [item["file_path"] for item in report["findings"]] == [name]
    assert "dall-e-3" in (repo / "reports" / "ai-bom.md").read_text(encoding="utf-8")
    assert "dall-e-3" not in file.read_text(encoding="utf-8")
    _git("add", "--", name)
    file.write_text('c.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    assert main(["--staged", "."]) == 0


def test_staged_source_removed_from_worktree_still_counts(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = repo / "app.py"
    file.write_text('c.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    _git("add", ".")
    file.unlink()
    assert main(["--staged", "--format", "json", "."]) == 1
    assert json.loads(capsys.readouterr().out)["error_count"] == 1


def test_hunks_keep_unchanged_import_context_and_ignore_unstaged_edits(
    repo: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    config = repo / "settings.py"
    config.write_text('ENGINE = "dall-e-3"\n', encoding="utf-8")
    caller = repo / "app.py"
    caller.write_text("from settings import ENGINE\n", encoding="utf-8")
    _git("add", ".")
    _git("commit", "-m", "Base")
    caller.write_text("from settings import ENGINE\nc.responses.create(model=ENGINE, input=[])\n", encoding="utf-8")
    assert main(["--diff", "HEAD", "--format", "json", "."]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["files_scanned"] == 1
    assert report["findings"][0]["line"] == 2
    _git("add", "app.py")
    config.write_text('ENGINE = "gpt-6.3-astra"\n', encoding="utf-8")
    assert main(["--staged", "--format", "json", "."]) == 1
    assert main(["--diff", "HEAD", "."]) == 0


def test_invalid_refs_are_input_errors(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--diff", "missing-ref", "."]) == 2
    assert main(["--diff=--stat", "."]) == 2
    assert main(["--verify-deny-diff", "missing-ref", "."]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_hunk_parser_respects_quoted_names_and_source_text() -> None:
    raw = (
        'diff --git "a/src/a\\tb.py" "b/src/a\\tb.py"\n'
        '--- "a/src/a\\tb.py"\n+++ "b/src/a\\tb.py"\n'
        '@@ -0,0 +1 @@\n+++ b/not-a-header\n@@ -6 +7,2 @@\n+one\n+two\n'
    )
    assert _parse_unified_diff_hunks(raw) == {"src/a\tb.py": {1, 7, 8}}


def test_settings_removal_is_compared_to_the_requested_revision(
    repo: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    settings = repo / ".claude" / "settings.json"
    settings.parent.mkdir()
    original = json.dumps({"permissions": {"deny": ["Read(private-file)"]}})
    settings.write_text(original, encoding="utf-8")
    _git("add", ".")
    _git("commit", "-m", "Base settings")
    settings.unlink()
    args = ["--verify-deny-diff", "HEAD", "--format", "json", "."]
    assert main(args) == 1
    report = capsys.readouterr().out
    assert "private-file" not in report
    assert json.loads(report)["findings"][0]["fingerprint"]
    assert main(["--staged", *args]) == 0
    _git("add", ".")
    settings.write_text(original, encoding="utf-8")
    assert main(["--staged", *args]) == 1
    assert main(args) == 0


def test_staged_import_and_inventory_use_logical_path_names(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    package = repo / "package"
    package.mkdir()
    settings = package / "values.py"
    settings.write_text('MODEL = "dall-e-3"\n', encoding="utf-8")
    app = package / "app.py"
    app.write_text("from .values import MODEL\nc.responses.create(model=MODEL, input=[])\n", encoding="utf-8")
    _git("add", ".")
    original = Path.resolve

    def resolve(path: Path, strict: bool = False) -> Path:
        # Simulate a different worktree target without requiring symlink privileges.
        if path == settings:
            return package / "other.py"
        return original(path, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve)
    assert main(["--staged", "--format", "json", "--bundle-out", "reports", "package"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert {issue["file_path"] for issue in report["findings"]} == {"package/app.py", "package/values.py"}
    assert "package/values.py" in (repo / "reports" / "ai-bom.md").read_text(encoding="utf-8")


def test_native_sidecars_record_scope_and_reject_mixed_comparisons(
    repo: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    source = repo / "app.py"
    source.write_text('client.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    _git("add", "app.py")
    _git("commit", "-m", "Base")
    for scope, args in (("full", []), ("diff", ["--diff", "HEAD"]), ("staged", ["--staged"])):
        output = scope + ".json"
        assert main([*args, "--fail-on", "none", "--json-out", output, "app.py"]) == 0
        report = json.loads(Path(output).read_bytes())
        assert report["scan_scope"] == scope
        assert report["error_count"] == (1 if scope == "full" else 0)
    capsys.readouterr()
    for other in ("diff.json", "staged.json"):
        assert main(["diff-reports", "full.json", other, "--fail-on", "none"]) == 2
        result = capsys.readouterr()
        assert "scan_scope" in result.err and not result.out
