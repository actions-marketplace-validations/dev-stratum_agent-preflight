"""Regression tests for scan policy, baseline accounting and report comparisons."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_preflight.cli import main
from agent_preflight.report_diff import diff_scan_reports


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".preflight.json").write_text("{}", encoding="utf-8")
    return tmp_path


def _scan(capsys: pytest.CaptureFixture[str], *args: str, code: int = 0) -> dict:
    assert main(["--format", "json", *args]) == code
    output = capsys.readouterr()
    assert not output.err
    return json.loads(output.out)


def test_cap_cannot_change_failure_score_or_counts(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "a.py").write_text("def unfinished():\n    pass\n", encoding="utf-8")
    (project / "z.py").write_text('client.responses.create(model="dall-e-3", input=[])\n', encoding="utf-8")
    full = _scan(capsys, ".", code=1)
    limited = _scan(capsys, "--max-findings", "1", "--github-output", "out.txt", ".", code=1)
    assert full["total_count"] == 2
    for key in ("error_count", "note_count", "total_count", "owasp_asi_score", "owasp_asi_grade", "by_rule"):
        assert full[key] == limited[key]
    assert limited["emitted_count"] == limited["truncated_count"] == 1
    assert limited["findings"][0]["severity"] == "error"
    assert limited["findings"][0]["file_path"] == "z.py"
    assert "findings_count=2" in (project / "out.txt").read_text(encoding="utf-8")
    assert main(["--format", "summary", "."]) == 1
    summary = capsys.readouterr().out
    assert "APF001" in summary and "APF103" in summary and "z.py" in summary


def test_occurrence_aware_baseline_and_legacy_compatibility(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = project / "app.py"
    call = 'client.responses.create(model="dall-e-3", input=[])\n'
    target.write_text(call, encoding="utf-8")
    initial = _scan(capsys, "--write-baseline", "base.json", ".", code=1)
    saved = (project / "base.json").read_text(encoding="utf-8")
    assert "client.responses" not in saved
    target.write_text("\n" + call + call, encoding="utf-8")
    legacy = {"version": "0.6.5", "fingerprints": [initial["findings"][0]["fingerprint"]]}
    (project / "legacy.json").write_text(json.dumps(legacy), encoding="utf-8")
    for baseline in ("base.json", "legacy.json"):
        after = _scan(capsys, "--baseline", baseline, ".", code=1)
        assert after["suppressed_count"] == after["baseline_suppressed_count"] == 1
        assert [f["line"] for f in after["findings"]] == [3]
    _scan(capsys, "--write-baseline", "double.json", "--max-findings", "1", ".", code=1)
    assert _scan(capsys, "--baseline", "double.json", ".")["suppressed_count"] == 2


def test_retirement_severity_increase_resurfaces(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "a.py").write_text('client.responses.create(model="gpt-4o", input=[])\n', encoding="utf-8")
    old = _scan(capsys, "--reference-date", "2026-12-25", "--write-baseline", "base.json", ".")
    same = _scan(capsys, "--reference-date", "2026-12-26", "--baseline", "base.json", ".")
    assert same["suppressed_count"] == 1
    new = _scan(capsys, "--reference-date", "2027-01-14", "--baseline", "base.json", ".", code=1)
    assert new["error_count"] == 1
    diff = diff_scan_reports(old, new)
    assert diff.to_dict()["escalated_count"] == 1 and diff.persistent_count == 1
    assert not diff.new_findings and not diff.resolved_findings
    for name, report in (("old", old), ("new", new)):
        (project / name).write_text(json.dumps(report), encoding="utf-8")
    assert main(["diff-reports", "old", "new"]) == 1
    assert "Escalated" in capsys.readouterr().out


def test_diff_matches_repeats_one_for_one() -> None:
    item = {"fingerprint": "same", "rule_id": "APF001", "file_path": "m.py", "severity": "warning", "line": 1}
    a = {"findings": [item, dict(item, line=2)]}
    b = {"findings": [dict(item, line=5), dict(item, line=6), dict(item, line=7)]}
    assert diff_scan_reports(a, b).persistent_count == 2
    assert diff_scan_reports(a, b).new_findings == [dict(item, line=7)]
    assert diff_scan_reports(b, a).resolved_findings == [dict(item, line=7)]


def test_diff_threshold_uses_only_new_and_escalated_occurrences() -> None:
    item = {"fingerprint": "same", "rule_id": "APF001", "file_path": "m.py", "severity": "note"}
    error = dict(item, severity="error", line=2)
    warning = dict(item, severity="warning", line=3)
    before = {"findings": [item, error], "error_count": 1, "note_count": 1}
    after = {
        "findings": [item, warning, error], "total_count": 3, "emitted_count": 3,
        "error_count": 1, "warning_count": 1, "note_count": 1, "truncated_count": 0,
    }
    delta = diff_scan_reports(before, after)
    assert delta.persistent_count == 2
    assert delta.new_findings == [item]
    assert delta.escalated_findings == [dict(warning, previous_severity="note")]
    assert delta.has_regressions() and delta.has_regressions("warning")
    assert not delta.has_regressions("error") and not delta.has_regressions("none")
    assert not diff_scan_reports(after, before).has_regressions()
    assert diff_scan_reports({"findings": []}, after).has_regressions("error")
    notes = diff_scan_reports({"findings": []}, {"findings": [item, item], "note_count": 2})
    assert notes.has_regressions() and not notes.has_regressions("warning")
    with pytest.raises(ValueError):
        notes.has_regressions("invalid")


@pytest.mark.parametrize(("field", "value"), [
    ("error_count", 1), ("warning_count", False), ("note_count", 0), ("note_count", 1.0),
    ("total_count", True), ("emitted_count", "1"), ("truncated_count", False),
    ("truncated_count", None), ("truncated_count", 0.0), ("truncated_count", -1),
])
def test_diff_rejects_inconsistent_counts_on_either_side(field: str, value: object) -> None:
    valid = {"findings": [{"rule_id": "APF001", "file_path": "m.py", "severity": "note"}]}
    invalid = {**valid, field: value}
    for before, after in ((valid, invalid), (invalid, valid)):
        with pytest.raises(ValueError, match=field):
            diff_scan_reports(before, after)


def test_diff_requires_matching_scope_and_defaults_legacy_reports_to_full() -> None:
    legacy = {"findings": []}
    full = dict(legacy, scan_scope="full")
    assert not diff_scan_reports(legacy, full).has_regressions()
    for scope in ("full", "diff", "staged"):
        report = dict(legacy, scan_scope=scope)
        assert not diff_scan_reports(report, report).has_regressions()
    for left, right in ((legacy, "diff"), (full, "staged"), (dict(legacy, scan_scope="diff"), "staged")):
        with pytest.raises(ValueError, match="scan_scope"):
            diff_scan_reports(left, dict(legacy, scan_scope=right))
    for invalid in ("selected", None, []):
        report = dict(legacy, scan_scope=invalid)
        with pytest.raises(ValueError, match="scan_scope"):
            diff_scan_reports(report, report)


@pytest.mark.parametrize("bad", ["{}", "[]", '{"fingerprints":[{}]}', '{"fingerprints":[""]}', "null", ""])
def test_baseline_input_must_be_valid(project: Path, capsys: pytest.CaptureFixture[str], bad: str) -> None:
    (project / "bad.json").write_text(bad, encoding="utf-8")
    assert main(["--baseline", "bad.json", "."]) == 2
    assert "baseline" in capsys.readouterr().err


def test_missing_inputs_and_partial_report_are_not_clean(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--baseline", "not-here.json", "."]) == 2
    assert main(["no-such-file.py"]) == 2
    assert main(["--only-rules", "APF000", "."]) == 2
    assert main(["--max-findings", "-1", "."]) == 2
    for bad in ({}, {"findings": [{}]}, {"findings": [], "truncated_count": 1}):
        (project / "bad").write_text(json.dumps(bad), encoding="utf-8")
        assert main(["diff-reports", "bad", "bad"]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_nonproduction_filter_counts_and_expiry(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "test_demo.py").write_text("def placeholder():\n    pass\n", encoding="utf-8")
    (project / "app.py").write_text(
        'client.responses.create(model="dall-e-3", input=[])  # preflight: ignore[APF001] expires=2026-12-29\n',
        encoding="utf-8",
    )
    before = _scan(capsys, "--reference-date", "2026-12-29", ".")
    assert before["path_filtered"] == {"APF103": 1}
    assert before["suppressed_count"] == 1
    after = _scan(capsys, "--strict-paths", "--reference-date", "2026-12-30", ".", code=1)
    assert after["path_filtered"] == {}
    assert after["expired_suppressions"] == 1
    assert after["total_count"] == 2
