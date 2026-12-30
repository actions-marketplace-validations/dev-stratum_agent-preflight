"""Portable AI-BOM and deterministic migration policy contracts."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.inventory import InventoryReport, McpServerEntry, build_inventory


def test_inventory_migration_horizon_and_project_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    policy = {"custom_retirements": {"team-model": {"sunset": "2027-01-03", "replacement": "team-next"}}}
    (tmp_path / ".preflight.json").write_text(json.dumps(policy), encoding="utf-8")
    (tmp_path / "app.py").write_text('c.responses.create(model="team-model", input=[])\n', encoding="utf-8")
    args = ["inventory", "--reference-date", "2026-12-29"]
    assert main([*args, "--fail-within", "4", "--format", "json", "."]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["reference_date"] == "2026-12-29"
    assert report["models"][0]["days_remaining"] == 5
    assert report["models"][0]["replacement"] == "team-next"
    assert main([*args, "--fail-within", "5", "."]) == 1
    markdown = capsys.readouterr().out
    assert "app.py:1" in markdown and "team-next" in markdown
    assert main(["inventory", "--reference-date", "2027-01-04", "--fail-within", "0", "."]) == 1
    assert main([*args, "--fail-within", "-1", "."]) == 2
    assert main(["inventory", "--reference-date", "20261229", "."]) == 2
    assert main(["posture", "--reference-date", "2027-02-29", "."]) == 2
    assert main(["--reference-date", "2026-12-32", "."]) == 2


def test_named_python_request_deadline_matches_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text(
        'choice = "gpt-4o"\n'
        'client.responses.create(model=choice, input=[])\n',
        encoding="utf-8",
    )
    args = ["--no-config", "--format", "json", "--reference-date", "2027-01-14", "."]
    assert main(args) == 1
    assert [row["line"] for row in json.loads(capsys.readouterr().out)["findings"]] == [2]
    assert main(["inventory", "--fail-within", "0", *args]) == 1
    row = json.loads(capsys.readouterr().out)["models"][0]
    assert row["model_id"] == "gpt-4o" and row["locations"] == ["app.py:2"]


def test_python_inventory_uses_the_binding_at_each_request(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text(
        'def send():\n'
        '    choice: str = "gpt-4o"\n'
        '    alias = choice\n'
        '    choice = "gpt-4.1"\n'
        '    payload = {"model": alias}\n'
        '    client.responses.create(model=choice, input=[])\n'
        '    choice = pick()\n'
        '    return client.responses.create(model=choice, input=[])\n',
        encoding="utf-8",
    )
    inv = build_inventory([source], root_dir=tmp_path)
    assert {m.model_id: m.locations for m in inv.models} == {
        "gpt-4o": ("app.py:5",), "gpt-4.1": ("app.py:6",),
    }


@pytest.mark.parametrize("use", [
    "def send(choice):\n    return client.responses.create(model=choice)",
    "lambda choice: client.responses.create(model=choice)",
    "[client.responses.create(model=choice) for choice in values]",
    "if condition:\n    choice = pick()\nclient.responses.create(model=choice)",
    "choice, other = pair\nclient.responses.create(model=choice)",
    "del choice\nclient.responses.create(model=choice)",
])
def test_python_inventory_drops_ambiguous_or_shadowed_names(tmp_path: Path, use: str) -> None:
    source = tmp_path / "app.py"
    source.write_text('choice = "gpt-4o"\n' + use + "\n", encoding="utf-8")
    assert build_inventory([source], root_dir=tmp_path).models == []


def test_custom_snapshot_deadline_matches_config_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    policy = {"custom_retirements": {"team-model": {"sunset": "2027-01-03", "replacement": "team-next"}}}
    (tmp_path / ".preflight.json").write_text(json.dumps(policy), encoding="utf-8")
    config = tmp_path / ".codex" / "config.toml"
    config.parent.mkdir()
    config.write_text(
        'model = "provider/team-model-2026-01-01"\n'
        'review_model = "team-model-experimental"\n',
        encoding="utf-8",
    )
    args = ["--format", "json", "--reference-date", "2027-01-03", "."]
    assert main(args) == 1
    assert [f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]] == ["APF001"]
    assert main(["inventory", "--fail-within", "0", *args]) == 1
    rows = json.loads(capsys.readouterr().out)["models"]
    assert [(row["model_id"], row["days_remaining"]) for row in rows] == [("team-model-2026-01-01", 0)]
    assert rows[0]["locations"] == [".codex/config.toml:1"]


def test_codex_profiles_and_anthropic_json_inventory(tmp_path: Path) -> None:
    config = tmp_path / ".codex" / "config.toml"
    config.parent.mkdir()
    config.write_text(
        'model = "gpt-6.3-astra"\n[profiles.review]\nmodel = "gpt-4o"\n'
        '[mcp_servers.docs]\ncommand = "uvx"\nargs = ["docs==1.2.3"]\n',
        encoding="utf-8",
    )
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text('{\n  "model": "claude-sonnet-4-5"\n}\n', encoding="utf-8-sig")
    source = tmp_path / "client.py"
    source.write_text('MODEL: str = "gpt-4o"\n', encoding="utf-8-sig")
    inv = build_inventory([settings, config, source, source], root_dir=tmp_path, reference_date=date(2026, 12, 29))
    assert inv.files_scanned == 3
    assert inv.agent_harnesses == ["claude-code", "codex"]
    assert inv.mcp_servers[0].pinned is True
    models = {m.model_id: m for m in inv.models}
    assert models["gpt-4o"].locations == (".codex/config.toml:3", "client.py:1")
    assert models["gpt-6.3-astra"].locations == (".codex/config.toml:1",)
    assert models["claude-sonnet-4-5"].locations == (".claude/settings.json:2",)


def test_endpoint_deadline_and_cyclonedx_services(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "translation.py").write_text('route = "/v1/audio/translations"\n', encoding="utf-8")
    args = ["inventory", "--no-config", "--reference-date", "2027-02-25", "--format", "cyclonedx"]
    assert main([*args, "--fail-within", "1", "."]) == 1
    cdx = json.loads(capsys.readouterr().out)
    assert validate_cyclonedx_aibom(cdx) == []
    assert cdx["services"][0]["name"] == "/v1/audio/translations"
    assert main([*args, "--fail-within", "0", "."]) == 0


def test_launcher_inventory_preserves_pin_semantics_and_omits_opaque_values(tmp_path: Path) -> None:
    settings = tmp_path / ".mcp.json"
    entries = {
        "range": {"command": "npx", "args": ["-y", "@scope/tool@^2.0.1"]},
        "exact": {"command": ["npx", "-y", "@scope/tool@2.0.1", "--token", "private-value"]},
        "digit": {"command": "npx", "args": ["@scope/tool2"]},
        "remote": {"url": "https://user:private-value@example.com/private-path?q=private-value#fragment"},
        "custom": {"command": "./tools/run", "args": ["private-value"]},
    }
    settings.write_text(json.dumps({"mcpServers": entries}), encoding="utf-8")
    inv = build_inventory([settings], root_dir=tmp_path)
    servers = {s.name: s for s in inv.mcp_servers}
    assert servers["range"].pinned is False
    assert servers["digit"].pinned is False
    assert servers["exact"].pinned is True
    assert servers["custom"].launcher == "run"
    assert servers["remote"].launcher == "https://example.com"
    cdx = build_cyclonedx_aibom(inv, repo_root=tmp_path)
    assert validate_cyclonedx_aibom(cdx) == []
    assert all(comp["type"] == "application" for comp in cdx["components"])
    assert cdx["services"][0]["name"] == "remote"
    for payload in (inv.to_dict(), cdx):
        for private in ("private-value", "private-path", "fragment", tmp_path.as_posix()):
            assert private not in json.dumps(payload)


def test_bom_is_stable_across_roots_and_changes_with_content(tmp_path: Path) -> None:
    a = McpServerEntry("docs", "mcp.json", "stdio", "npx docs@1.2.3", True)
    b = McpServerEntry("docs", "mcp.json", "stdio", "npx docs@1.2.4", True)
    first = build_cyclonedx_aibom(InventoryReport(1, mcp_servers=[a]), tmp_path / "one")
    second = build_cyclonedx_aibom(InventoryReport(1, mcp_servers=[a]), tmp_path / "two")
    updated = build_cyclonedx_aibom(InventoryReport(1, mcp_servers=[b]), tmp_path / "one")
    assert first == second
    assert first["serialNumber"] != updated["serialNumber"]
    duplicates = build_cyclonedx_aibom(InventoryReport(1, mcp_servers=[a, b, a]))
    assert validate_cyclonedx_aibom(duplicates) == []
    assert len({item["bom-ref"] for item in duplicates["components"]}) == 2
    first["components"].append(first["components"][0])
    assert validate_cyclonedx_aibom(first)
    first["components"][0]["type"] = []
    assert validate_cyclonedx_aibom(first)


def test_inventory_and_scan_share_literal_and_shorthand_request_bindings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "client.ts").write_text(
        'const model: string = "dall-e-3";\n'
        'c.responses.create({model, input: []});\n'
        'c.responses.create({"model": "gpt-4o", input: []});\n',
        encoding="utf-8",
    )
    args = ["--no-config", "--format", "json", "--reference-date", "2026-12-29", "."]
    assert main(["inventory", *args]) == 0
    rows = json.loads(capsys.readouterr().out)["models"]
    assert [row["locations"] for row in rows] == [["client.ts:2"], ["client.ts:3"]]
    assert main(args) == 1
    issues = json.loads(capsys.readouterr().out)["findings"]
    assert [(f["rule_id"], f["line"]) for f in issues] == [("APF001", 2), ("APF001", 3)]


def test_production_only_limits_deadlines_without_hiding_test_inventory_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "demo.py").write_text('model = "dall-e-3"\n', encoding="utf-8")
    (tmp_path / "app.py").write_text('model = "gpt-4o"\n', encoding="utf-8")
    args = ["inventory", "--no-config", "--reference-date", "2026-12-29", "--format", "json"]
    assert main([*args, "--fail-within", "0", "."]) == 1
    assert json.loads(capsys.readouterr().out)["files_scanned"] == 2
    assert main([*args, "--production-only", "--fail-within", "0", "."]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["files_scanned"] == 1 and report["earliest_breakage"]["days_remaining"] == 16
    assert main([*args, "--production-only", "--fail-within", "16", "."]) == 1


def test_endpoint_routes_use_path_boundaries_in_scan_and_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text(
        'guide = "Use /v1/threads in this example"\n'
        'unrelated = "https://api.example.com/v1/threads"\n'
        'near = "/v1/threads_archive"\n'
        'client.send("https://api.openai.com/v1/threads/sample?x=1")\n',
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'const changed = "/v1/threads_archive";\n'
        'const route = "/v1/threads?x=1";\n',
        encoding="utf-8",
    )
    args = ["--no-config", "--reference-date", "2026-12-29", "--format", "json", "."]
    assert main(["inventory", *args]) == 0
    rows = json.loads(capsys.readouterr().out)["endpoints"]
    assert len(rows) == 1 and rows[0]["locations"] == ["app.py:4", "app.ts:2"]
    assert main(args) == 1
    issues = json.loads(capsys.readouterr().out)["findings"]
    assert [(f["rule_id"], f["line"]) for f in issues] == [("APF001", 4), ("APF001", 2)]
