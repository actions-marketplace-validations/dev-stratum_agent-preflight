"""Mixed-provider and lossless-edit tests for migration previews."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.codemod import transform_source


def test_mixed_provider_typescript_respects_each_request() -> None:
    before = (
        'const example = "gpt-6.3-astra";\n'
        'const config = {max_tokens: 5, service_tier: "ultrafast", model: "gpt-4o"};\n'
        'a.responses.create({model:"gpt-6.3-astra", max_tokens: 12, input: [], service_tier:"ultrafast", nested:{max_tokens:3}});\n'
        'b.messages.create({model:"claude-sonnet-5-5", max_tokens:20, output_format: {type:"json", options:[1,2]}});\n'
        'c.chat.completions.create({model:"gpt-4o", max_tokens:30, messages:[]});\n'
    )
    changed, count = transform_source(before, "mixed.ts", allow_model_migrations=True)
    assert count == 4
    assert before.splitlines()[1] in changed
    assert 'max_output_tokens: 12' in changed and 'service_tier:"fast"' in changed
    assert 'nested:{max_tokens:3}' in changed
    assert 'max_tokens:20, output_config: { format: {type:"json", options:[1,2]} }' in changed
    assert 'model:"gpt-6.2-astra", max_tokens:30' in changed
    assert transform_source(changed, "mixed.ts", allow_model_migrations=True) == (changed, 0)


@pytest.mark.parametrize("text", [
    'c.responses.create({max_tokens:1, max_output_tokens:2});',
    'c.messages.create({model:"claude-sonnet-5-5", output_format: f(), output_config: {}});',
    'c.responses.create({model:"gpt-4o", ...opts, max_tokens: 2});',
    'c.responses.create({model:"gpt-4o", max_tokens: 2',
    'const unrelated = {model:"gpt-4o", output_format: 1};',
])
def test_ambiguous_js_edits_are_left_for_review(text: str) -> None:
    assert transform_source(text, "lib.tsx", allow_model_migrations=True) == (text, 0)


def test_python_scopes_and_adjacent_removals_preserve_valid_syntax() -> None:
    src = (
        'x = custom(model="claude-sonnet-5-5", temperature=1, output_format=config)\n'
        'y = unrelated(model="gpt-6.3-astra", service_tier="ultrafast", max_tokens=1)\n'
        'z = a.chat.completions.create(model="gpt-6.3-astra", max_tokens=2)\n'
        'a.messages.create(model="claude-sonnet-5-5", messages=[], temperature=1, top_p=0.2, top_k=3)\n'
        'a.messages.create(model="claude-sonnet-5-5", messages=[], temperature=measure())\n'
        'a.responses.create(model="gpt-4o", input=[], instructions="déjà", max_tokens = (limit + 1))\n'
    )
    updated, count = transform_source(src, "main.py", allow_model_migrations=True)
    ast.parse(updated)
    assert count >= 5
    assert updated.splitlines()[:3] == src.splitlines()[:3]
    assert all(key not in updated.splitlines()[3] for key in ("temperature", "top_p", "top_k"))
    assert updated.splitlines()[4] == src.splitlines()[4]
    assert 'max_output_tokens = (limit + 1)' in updated
    assert '{"role": "developer", "content": "déjà"}' in updated
    assert transform_source(updated, "main.py", allow_model_migrations=True) == (updated, 0)


def test_go_requires_a_real_unaliased_time_import() -> None:
    for line in ('const label = "time"', 'import t "time"', 'import _ "time"'):
        src = 'package p\nimport "net/http"\n' + line + '\nvar c = http.Client{}\n'
        assert transform_source(src, "client.go") == (src, 0)


def test_dry_run_and_apply_are_relative_and_preserve_bom_crlf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "client.py"
    raw = b'\xef\xbb\xbf# sample\r\nc.responses.create(max_tokens=2)\r\n'
    f.write_bytes(raw)
    assert main(["--no-config", "--fix-dry-run", "."]) == 0
    preview = capsys.readouterr().out
    assert "--- a/client.py" in preview and "+++ b/client.py" in preview
    assert f.read_bytes() == raw
    assert main(["--no-config", "--fix", "."]) == 0
    assert f.read_bytes() == raw.replace(b"max_tokens", b"max_output_tokens")
    assert capsys.readouterr().out == preview
    assert main(["--no-config", "--fix", "."]) == 0
    assert capsys.readouterr().out == ""


def test_python_does_not_guess_cache_ttls_or_unpacked_keyword_conflicts() -> None:
    for args in (
        'prompt_cache_retention="24h"', "prompt_cache_retention=duration",
        "max_tokens=12, **defaults", "**defaults, response_format=spec",
    ):
        src = f"c.responses.create({args})\n"
        assert transform_source(src, "app.py") == (src, 0)
    literal = 'c.responses.create(prompt_cache_retention="30m")\n'
    assert transform_source(literal, "app.py") == ('c.responses.create(prompt_cache_options={"ttl": "30m"})\n', 1)


def test_preview_marks_missing_newline_and_edit_preserves_mixed_endings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    src = b"# head\r\n# next\nc.responses.create(max_tokens=2)"
    path = tmp_path / "client.py"
    path.write_bytes(src)
    assert main(["--no-config", "--fix", "client.py"]) == 0
    assert path.read_bytes() == src.replace(b"max_tokens", b"max_output_tokens")
    assert capsys.readouterr().out.count("\\ No newline at end of file\n") == 2
