"""Interoperability, privacy and determinism contracts for all report renderers."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.inventory import InventoryReport
from agent_preflight.models import Category, Finding, ScanReport, Severity, TaintHop
from agent_preflight.sarif import (
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    format_markdown_pr,
    validate_codex_csv,
    validate_codex_findings_json,
    validate_sarif_report,
)

ROOT = Path(__file__).resolve().parents[1]


def _finding() -> Finding:
    return Finding(
        rule_id="APF003", severity=Severity.ERROR, category=Category.MIGRATION,
        message="Unsupported choice.", file_path="lib/module.py", line=3,
        snippet="client.responses.create(**params)",
    )


def test_diagnostic_identity_survives_moves_and_distinguishes_same_line() -> None:
    first = _finding()
    second = replace(first, message="Unsupported parameter.")
    third = replace(first, line=7)
    report = ScanReport([first, second, third])
    entries = build_codex_findings_json(report)["findings"]
    assert len({row["occurrenceId"] for row in entries}) == 3
    assert entries[0]["findingId"] != entries[1]["findingId"]
    assert entries[0]["findingId"] == entries[2]["findingId"]
    assert entries[0]["identity"] == entries[2]["identity"]
    results = build_sarif_report(report)["runs"][0]["results"]
    assert len({row["partialFingerprints"]["primaryLocationLineHash"] for row in results}) == 3
    partial = build_codex_findings_json(ScanReport([second]))["findings"][0]
    assert partial["findingId"] == entries[1]["findingId"]


def test_full_benchmark_interop_and_no_checkout_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    bundle = tmp_path / "bundle"
    args = [
        "--no-config", "--reference-date", "2026-12-29", "--format", "json", "--fail-on", "none",
        "--bundle-out", str(bundle), "--verify-codex-schema", str(ROOT / "benchmarks" / "vulnerable"),
    ]
    assert main(args) == 0
    output = capsys.readouterr().out
    assert ROOT.as_posix() not in output
    full = json.loads(output)
    assert any(f["reachability"] == "cross-file" for f in full["findings"])
    assert all(not Path(hop["file_path"]).is_absolute() for f in full["findings"] for hop in f["taint_hops"])
    first = {p.name: p.read_bytes() for p in bundle.iterdir()}
    assert len(first) == 7
    assert all(b"\r" not in content and ROOT.as_posix().encode() not in content for content in first.values())
    assert main(["--max-findings", "1", *args]) == 0
    short = json.loads(capsys.readouterr().out)
    assert len(short["findings"]) == 1
    assert short["attack_chains"] == full["attack_chains"]
    assert short["owasp_asi_score"] == full["owasp_asi_score"]
    assert {p.name: p.read_bytes() for p in bundle.iterdir()} == first
    rows = list(csv.DictReader(io.StringIO(first["codex-findings.csv"].decode())))
    doc = json.loads(first["codex-findings.json"])
    assert validate_codex_csv(first["codex-findings.csv"].decode()) == []
    assert validate_codex_findings_json(doc) == []
    assert validate_sarif_report(json.loads(first["report.sarif"])) == []
    assert validate_cyclonedx_aibom(json.loads(first["aibom.cdx.json"])) == []
    assert len(rows) == full["total_count"] == len({row["occurrence_id"] for row in rows})
    assert [r["occurrence_id"] for r in rows] == [f["occurrenceId"] for f in doc["findings"]]
    assert [r["finding_id"] for r in rows] == [f["findingId"] for f in doc["findings"]]


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_known_sensitive_evidence_is_not_echoed(
    scheme: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    marker = "ghp_" + "0" * 36
    (tmp_path / "a.py").write_text(f'TOKEN = "{marker}"; c.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    (tmp_path / "mcp.json").write_text(json.dumps({
        "mcpServers": {"demo": {"url": f"{scheme}://account:private-value@example.com/mcp?token=private-value"}},
    }), encoding="utf-8")
    bundle = tmp_path / "results"
    assert main(["--no-config", "--format", "json", "--bundle-out", str(bundle), "."]) == 1
    output = capsys.readouterr().out
    rules = {f["rule_id"] for f in json.loads(output)["findings"]}
    assert rules >= {"APF001", "APF302"}
    assert ("APF303" in rules) == (scheme == "http")
    assert main(["--no-config", "--only-rules", "APF001", "--format", "json", "."]) == 1
    for content in (output, capsys.readouterr().out, *(p.read_text(encoding="utf-8") for p in bundle.iterdir())):
        assert marker not in content and "private-value" not in content
        assert tmp_path.as_posix() not in content


def test_special_character_paths_and_multiline_markdown() -> None:
    path = "a/b #1%π.py"
    item = replace(_finding(), file_path=path, message="<i>\n|[example](test)", taint_hops=(TaintHop(path, 1, "q", "call"),))
    report = ScanReport([item])
    result = build_sarif_report(report)["runs"][0]["results"][0]
    uri = "a/b%20%231%25%CF%80.py"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri
    step = result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
    assert step["physicalLocation"]["artifactLocation"]["uri"] == uri
    assert build_codex_findings_json(report)["findings"][0]["locations"][0]["path"] == path
    markdown = format_markdown_pr(report)
    assert "<i>" not in markdown and "[example](" not in markdown and r"\|" in markdown


def test_structural_validators_reject_malformed_input_gracefully() -> None:
    report = ScanReport([_finding()])
    doc = build_codex_findings_json(report)
    doc["findings"].append(doc["findings"][0])
    assert validate_codex_findings_json(doc)
    doc["findings"][0]["severity"]["level"] = {}
    doc["findings"][0]["confidence"]["level"] = []
    assert validate_codex_findings_json(doc)
    doc = build_codex_findings_json(report)
    doc["findings"][0]["locations"][0]["startLine"] = True
    assert validate_codex_findings_json(doc)
    text = build_codex_csv(report)
    assert validate_codex_csv(text + text.splitlines(keepends=True)[1])
    assert validate_codex_csv('"\r')


def test_sarif_checks_rule_links_locations_and_occurrences() -> None:
    item = _finding()
    doc = build_sarif_report(ScanReport([item, item]))
    assert validate_sarif_report(doc) == []
    results = doc["runs"][0]["results"]
    results[1]["ruleId"] = "APF000"
    results[1]["partialFingerprints"] = results[0]["partialFingerprints"]
    location = results[1]["locations"][0]["physicalLocation"]
    location["artifactLocation"]["uri"] = "invalid path.py"
    location["region"]["startLine"] = False
    assert len(validate_sarif_report(doc)) == 4
    assert validate_sarif_report({"version": "2.1.0", "runs": [{}]})


def test_html_limit_changes_only_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text('c.responses.create(model="dall-e-3", input=[])\n' * 3, encoding="utf-8")
    assert main([
        "--no-config", "--format", "html", "--max-findings", "1", "--reference-date", "2026-12-29",
        "--html-out", "report.html", "--sarif-out", "report.sarif", ".",
    ]) == 1
    short = capsys.readouterr().out
    full = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "Showing 1 of 3" in short and "Showing 1 of 3" not in full
    for html in (short, full):
        assert "Findings (3)" in html and "Findings by rule" in html
        assert "Policy date 2026-12-29" in html and html.count("<script") == 0
    assert "app.py:3" in full and "app.py:3" not in short
    assert len(json.loads((tmp_path / "report.sarif").read_bytes())["runs"][0]["results"]) == 3


def test_no_partial_bundle_on_validation_or_name_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    report = tmp_path / "results" / "report.html"
    report.parent.mkdir()
    report.write_text("previous", encoding="utf-8")
    assert main(["--no-config", "--bundle-out", "results", "--sarif-out", str(report), "."]) == 2
    monkeypatch.setattr("agent_preflight.artifacts.validate_cyclonedx_aibom", lambda doc: ["bad input"])
    assert main(["--no-config", "--bundle-out", "results", "."]) == 2
    assert list(report.parent.iterdir()) == [report]
    assert report.read_bytes() == b"previous"


def test_native_json_sidecar_remains_complete_and_comparable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "app.py"
    call = 'client.responses.create(model="dall-e-3", input=[])\n'
    source.write_text(call * 2, encoding="utf-8")
    common = ["--no-config", "--reference-date", "2026-12-30"]
    assert main([*common, "--format", "json", "app.py"]) == 1
    complete = capsys.readouterr().out
    assert main([
        *common, "--format", "json", "--max-findings", "1", "--json-out", "out/before.json",
        "--bundle-out", "bundle", "app.py",
    ]) == 1
    limited = json.loads(capsys.readouterr().out)
    assert limited["emitted_count"] == 1 and limited["truncated_count"] == 1
    assert Path("out/before.json").read_bytes() == complete.encode()
    assert json.loads(complete)["scan_scope"] == "full"
    assert len(list(Path("bundle").iterdir())) == 7
    assert tmp_path.as_posix() not in complete

    source.write_text(call + "def unfinished():\n    pass\n", encoding="utf-8")
    assert main([*common, "--format", "summary", "--json-out", "out/after.json", "app.py"]) == 1
    assert "APF103" in capsys.readouterr().out
    diff = ["diff-reports", "out/before.json", "out/after.json", "--format", "json"]
    assert main(diff) == 1
    changes = json.loads(capsys.readouterr().out)
    assert changes["persistent_count"] == changes["new_count"] == changes["resolved_count"] == 1
    assert changes["new_findings"][0]["rule_id"] == "APF103"
    assert main([*diff, "--fail-on", "error"]) == 0
    assert json.loads(capsys.readouterr().out) == changes
    assert main([*diff, "--fail-on", "none"]) == 0


@pytest.mark.parametrize("other", [
    "--sarif-out", "--html-out", "--write-baseline", "--github-output",
])
def test_sidecar_conflicts_leave_existing_files_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, other: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("app.py").write_text("n = 1\n", encoding="utf-8")
    Path("result").write_bytes(b"previous")
    assert main(["--no-config", "--json-out", "result", other, "./result", "app.py"]) == 2
    assert Path("result").read_bytes() == b"previous"
    assert main(["--no-config", "--json-out", "app.py", "app.py"]) == 2
    assert Path("app.py").read_text(encoding="utf-8") == "n = 1\n"


def test_reject_overwriting_the_loaded_baseline_or_a_parent_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("app.py").write_text("n = 1\n", encoding="utf-8")
    Path("reviewed.json").write_bytes(b'{"fingerprints":[]}')
    assert main(["--no-config", "--json-out", "reviewed.json", "--baseline", "reviewed.json", "."]) == 2
    assert Path("reviewed.json").read_bytes() == b'{"fingerprints":[]}'
    assert main(["--no-config", "--json-out", "reports", "--bundle-out", "reports", "."]) == 2
    assert not Path("reports").exists()


def test_inventory_policy_date_travels_with_the_ai_bom() -> None:
    first = build_cyclonedx_aibom(InventoryReport(1, reference_date="2026-12-30"))
    second = build_cyclonedx_aibom(InventoryReport(1, reference_date="2026-12-31"))
    assert first["metadata"]["properties"] == [
        {"name": "agent-preflight:reference_date", "value": "2026-12-30"},
    ]
    assert validate_cyclonedx_aibom(first) == []
    assert first["serialNumber"] != second["serialNumber"]
