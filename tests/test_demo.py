"""The quickstart exercises the real scanner without opening a project."""

from pathlib import Path

import pytest

from agent_preflight.cli import main


def test_demo_is_reproducible_and_ignores_the_working_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".preflight.json").write_bytes(b"invalid policy")
    (tmp_path / "app.py").write_bytes(b"raise AssertionError\n")
    original = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert main(["demo"]) == 0
    first = capsys.readouterr()
    assert not first.err
    assert "2026-12-31" in first.out
    before, after = first.out.split("3. After | 1 remaining")
    assert "2 findings" in before
    assert "app.py:1  APF001" in before and "2027-01-14" in before
    assert '- client.responses.create(model="gpt-4.1-mini"' in before
    assert '+ client.responses.create(model="gpt-6-luna"' in before
    assert "app.py:1" not in after
    for block in (before, after):
        assert "app.py:2  APF001" in block and "gpt-4o-mini-tts" in block and "2027-01-06" in block
    assert "Realtime API" in after
    assert main(["demo"]) == 0
    assert capsys.readouterr() == first
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == original


def test_demo_cannot_be_given_an_edit_or_scan_target() -> None:
    with pytest.raises(SystemExit) as error:
        main(["demo", "--fix", "."])
    assert error.value.code == 2
