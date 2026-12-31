"""Offline command-line entry point and output routing."""

from __future__ import annotations

import argparse
import io
import json
import sys
from datetime import date
from importlib.resources import files
from pathlib import Path
from typing import Sequence

from agent_preflight.agent_lock import DEFAULT_LOCKFILE_NAME, build_lockfile, verify_lockfile
from agent_preflight.artifacts import build_artifacts, scan_json, write_artifacts
from agent_preflight.attack_chains import correlate_attack_chains, format_attack_chains_markdown
from agent_preflight.codemod import run_codemods, transform_source
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.git_inputs import _parse_unified_diff_hunks as _parse_unified_diff_hunks
from agent_preflight.git_inputs import git_diff_hunks, index_entries, read_index
from agent_preflight.harness_scanner import SUPPORTED_HARNESSES
from agent_preflight.html_report import render_html_report
from agent_preflight.inventory import InventoryReport, build_inventory, format_inventory_markdown
from agent_preflight.mcp_audit import audit_mcp_snapshots, format_mcp_audit_markdown
from agent_preflight.models import TOOL_VERSION, Category, Finding, ScanReport, Severity
from agent_preflight.owasp_asi import AsiPosture, compute_asi_posture, format_asi_markdown, map_rule_to_asi
from agent_preflight.project import _find_project_config as _find_project_config
from agent_preflight.project import load_project, reference_day, validate_rules
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.reporting import portable_path
from agent_preflight.report_diff import diff_scan_reports, format_report_diff_markdown
from agent_preflight.rules import (
    MODEL_RETIREMENTS,
    RULES,
    has_unicode_tag_smuggling,
    is_non_production_path,
    resolve_retirement_status,
)
from agent_preflight.sarif import (
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    format_github_annotations,
    format_markdown_pr,
    sarif_to_json,
    validate_codex_csv,
    validate_codex_findings_json,
    validate_sarif_report,
)
from agent_preflight.scan import scan_files
from agent_preflight.stream_gate import McpPolicyError, McpToolFirewall
from agent_preflight.triage import apply_baseline, build_baseline, format_summary, limit_details

_SUBCOMMANDS: frozenset[str] = frozenset({
    "scan", "posture", "inventory", "audit-mcp", "lock", "verify-lock", "diff-reports", "doctor", "demo",
})


def _format_text(report: ScanReport, details: ScanReport) -> str:
    lines: list[str] = []
    for item in details.findings:
        lines.append(f"{item.file_path}:{item.line}:{item.column} [{item.severity.value.upper()}] {item.rule_id}: {item.message}")
        if item.taint_hops:
            chain = " -> ".join(f"{Path(h.file_path).name}:{h.line}({h.symbol})" for h in item.taint_hops)
            lines.append(f"  flow: {chain}")
    suffix = f", {details.truncated_count} truncated" if details.truncated_count > 0 else ""
    lines.append(
        f"Scanned {report.files_scanned} file(s): "
        f"{report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.note_count} note(s), {report.suppressed_count} suppressed{suffix}."
    )
    return "\n".join(lines) + "\n"


def _write_github_output(out_file: str, report: ScanReport, posture: AsiPosture | None = None) -> None:
    entries = [
        f"findings_count={report.total_count}",
        f"note_count={report.note_count}",
        f"suppressed_count={report.suppressed_count}",
        f"error_count={report.error_count}",
        f"warning_count={report.warning_count}",
        f"files_scanned={report.files_scanned}",
    ]
    if posture is not None:
        entries.append(f"owasp_asi_score={posture.score}")
        entries.append(f"owasp_asi_grade={posture.grade}")
    with Path(out_file).open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(entries) + "\n")


def _run_posture_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight posture")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--exclude", default="", help="Comma-separated path fragments to skip.")
    parser.add_argument("--fail-below", type=int, default=0, help="Minimum acceptable posture score (0-100).")
    parser.add_argument("--no-config", action="store_true", help="Ignore .preflight.json discovery.")
    parser.add_argument("--reference-date", default="", help="Evaluate policy at YYYY-MM-DD (default UTC today).")
    parser.add_argument("--strict-paths", action="store_true", help="Apply production rule policy to all paths.")
    opts = parser.parse_args(raw_args)
    if not 0 <= opts.fail_below <= 100:
        raise ValueError("--fail-below must be between 0 and 100.")
    project = load_project(opts.no_config, opts.exclude)
    base_dir = project.root
    day = reference_day(opts.reference_date)
    targets = project.targets(opts.paths)
    report = scan_files(
        targets, base_dir, project.retirements, disabled=project.disabled,
        strict_paths=opts.strict_paths, reference_date=day,
    )
    if report.errors:
        raise ValueError(" ".join(report.errors))
    chains = correlate_attack_chains(report, repo_root=base_dir)
    posture = compute_asi_posture(report, chain_count=len(chains))

    if opts.format == "json":
        payload = posture.to_dict()
        payload["files_scanned"] = report.files_scanned
        payload["reference_date"] = day.isoformat()
        payload["attack_chains"] = [ch.to_dict() for ch in chains]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(format_asi_markdown(posture) + "\n" + format_attack_chains_markdown(chains))
    return 1 if opts.fail_below > 0 and posture.score < opts.fail_below else 0


def _run_inventory_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight inventory")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--format", choices=("markdown", "json", "cyclonedx"), default="markdown")
    parser.add_argument("--exclude", default="", help="Comma-separated path fragments to skip.")
    parser.add_argument("--reference-date", default="", help="Evaluate policy at YYYY-MM-DD (default UTC today).")
    parser.add_argument(
        "--production-only", action="store_true", help="Exclude recognized test, example and fixture paths from inventory.",
    )
    parser.add_argument("--fail-within", type=int, help="Fail for overdue or upcoming retirements within N days.")
    parser.add_argument("--no-config", action="store_true", help="Ignore .preflight.json discovery.")
    opts = parser.parse_args(raw_args)

    project = load_project(opts.no_config, opts.exclude)
    base_dir = project.root
    day = reference_day(opts.reference_date)
    targets = project.targets(opts.paths)
    if opts.production_only:
        targets = [path for path in targets if not is_non_production_path(portable_path(str(path), base_dir))]
    inv = build_inventory(targets, root_dir=base_dir, extra_retirements=project.retirements, reference_date=day)
    due = opts.fail_within is not None and inv.due_within(opts.fail_within)
    if opts.format == "cyclonedx":
        cdx = build_cyclonedx_aibom(inv, repo_root=base_dir)
        errors = validate_cyclonedx_aibom(cdx)
        if errors:
            raise ValueError("Invalid CycloneDX export: " + ", ".join(errors))
        sys.stdout.write(json.dumps(cdx, indent=2) + "\n")
    elif opts.format == "json":
        sys.stdout.write(json.dumps(inv.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(format_inventory_markdown(inv))
    return 1 if due else 0


def _run_audit_mcp_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight audit-mcp")
    parser.add_argument("snapshots", nargs="+")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    opts = parser.parse_args(raw_args)
    audit = audit_mcp_snapshots([Path(item) for item in opts.snapshots])
    sys.stdout.write(json.dumps(audit.to_dict(), indent=2) + "\n" if opts.format == "json" else format_mcp_audit_markdown(audit))
    return 2 if audit.errors else (0 if audit.passed else 1)


def _run_lock_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight lock")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--out", default=DEFAULT_LOCKFILE_NAME)
    opts = parser.parse_args(raw_args)
    project = load_project()
    base_dir = project.root
    targets = project.targets(opts.paths, lock=True)
    lock_doc = build_lockfile(targets, base_dir)
    out_file = Path(opts.out) if Path(opts.out).is_absolute() else (base_dir / opts.out)
    out_file.write_bytes((json.dumps(lock_doc, indent=2) + "\n").encode("utf-8"))
    entries = lock_doc.get("entries")
    print(f"Wrote {len(entries) if isinstance(entries, dict) else 0} integrity hash(es) to {out_file.name}.")
    return 0


def _run_verify_lock_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight verify-lock")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--lockfile", default=DEFAULT_LOCKFILE_NAME)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    opts = parser.parse_args(raw_args)
    project = load_project()
    base_dir = project.root
    lf = Path(opts.lockfile) if Path(opts.lockfile).is_absolute() else (base_dir / opts.lockfile)
    if not lf.is_file():
        raise ValueError(f"Lockfile not found: {lf.name}")
    loaded = json.loads(lf.read_text(encoding="utf-8-sig"))
    if not isinstance(loaded, dict):
        print("agent-preflight error: lockfile root must be a JSON object.", file=sys.stderr)
        return 2
    targets = project.targets(opts.paths, lock=True)
    res = verify_lockfile(loaded, targets, base_dir)
    if opts.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(f"Lock verification: {'OK' if res.ok else 'DRIFT DETECTED'} (modified={len(res.modified)}, added={len(res.added)}, removed={len(res.removed)})\n")
        for item in res.modified:
            sys.stdout.write(f"  MODIFIED: {item}\n")
        for item in res.added:
            sys.stdout.write(f"  ADDED: {item}\n")
        for item in res.removed:
            sys.stdout.write(f"  REMOVED: {item}\n")
    return 0 if res.ok else 1


def _run_diff_reports_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight diff-reports")
    parser.add_argument("old_report")
    parser.add_argument("new_report")
    parser.add_argument(
        "--fail-on", choices=("error", "warning", "note", "none"), default="note",
        help="Fail on new or escalated findings at this severity or higher (default note).",
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    opts = parser.parse_args(raw_args)
    old_doc = json.loads(Path(opts.old_report).read_text(encoding="utf-8-sig"))
    new_doc = json.loads(Path(opts.new_report).read_text(encoding="utf-8-sig"))
    if not isinstance(old_doc, dict) or not isinstance(new_doc, dict):
        print("agent-preflight error: report files must be JSON objects.", file=sys.stderr)
        return 2
    delta = diff_scan_reports(old_doc, new_doc)
    sys.stdout.write(json.dumps(delta.to_dict(), indent=2) + "\n" if opts.format == "json" else format_report_diff_markdown(delta))
    return 1 if delta.has_regressions(opts.fail_on) else 0


def _run_demo_cli(raw_args: Sequence[str]) -> int:
    """Run a real scan, preview and rescan without loading any project files."""
    parser = argparse.ArgumentParser(
        prog="agent-preflight demo",
        description="Try an offline migration review on a built-in Python sample.",
    )
    parser.parse_args(raw_args)
    day = date(2026, 12, 31)
    label = "app.py"
    source = (
        'client.responses.create(model="gpt-4.1-mini", input="Hello")\n'
        'client.audio.speech.create(model="gpt-4o-mini-tts", voice="alloy", input="Hello")\n'
    )
    before, _ = scan_python_source(source, label, reference_date=day)
    preview, _ = transform_source(source, label, allow_model_migrations=True)
    after, _ = scan_python_source(preview, label, reference_date=day)

    print(f"Offline migration demo | Sample date {day}")
    print("Only the built-in sample is scanned. No files change and no API calls run.")
    print(f"\n1. Before | {len(before)} findings")
    for item in before:
        deadline = item.message.partition(";")[0]
        print(f"   {item.file_path}:{item.line}  {item.rule_id}  {deadline}")
    print("\n2. Preview | Proposed edit in memory")
    for old, new in zip(source.splitlines(), preview.splitlines()):
        if old != new:
            print(f"   - {old}\n   + {new}")
    print(f"\n3. After | {len(after)} remaining")
    for item in after:
        print(f"   {item.file_path}:{item.line}  {item.rule_id}  {item.message.partition(';')[0]}")
    print("   The speech replacement requires the Realtime API. Test before deploying.")
    return 0


def _run_doctor_cli(raw_args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-preflight doctor")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    opts = parser.parse_args(raw_args)

    py_ok = sys.version_info >= (3, 10)
    py_typed_file = files("agent_preflight").joinpath("py.typed")
    py_typed_ok = py_typed_file.is_file() and py_typed_file.read_bytes() == b"\n"
    sample = ScanReport(
        findings=[Finding(rule_id="APF201", severity=Severity.ERROR, category=Category.SECURITY, message="Self-test finding.", file_path="src/demo.py", line=1, snippet="os.system(x)", remediation="Use subprocess.run with shell=False.", cwe_id="CWE-78", confidence="high")],
        files_scanned=1,
    )
    sarif_errs = validate_sarif_report(build_sarif_report(sample))
    csv_errs = validate_codex_csv(build_codex_csv(sample))
    json_errs = validate_codex_findings_json(build_codex_findings_json(sample))
    cdx_errs = validate_cyclonedx_aibom(build_cyclonedx_aibom(InventoryReport(files_scanned=0)))
    owasp_asi_ok = all(bool(map_rule_to_asi(rid)) for rid in RULES)

    tag_parity_ok = has_unicode_tag_smuggling("a" + chr(0xE0041)) and not has_unicode_tag_smuggling("clean")
    fw_check = McpToolFirewall(allowed_issuer="https://auth.example.com")
    issuer_parity_ok = False
    try:
        fw_check.validate_oauth_issuer("https://auth.example.com")
        try:
            fw_check.validate_oauth_issuer("https://other.example.com")
        except McpPolicyError:
            issuer_parity_ok = True
    except McpPolicyError:
        issuer_parity_ok = False

    upcoming: list[tuple[int, str, str]] = []
    for m_id, (sunset_iso, _repl, _note) in MODEL_RETIREMENTS.items():
        status, _sev, days = resolve_retirement_status(sunset_iso)
        if status != "shutdown":
            upcoming.append((days, sunset_iso, m_id))
    upcoming.sort()
    next_ret = {"model": upcoming[0][2], "date": upcoming[0][1], "days": upcoming[0][0]} if upcoming else None
    ok = py_ok and py_typed_ok and not sarif_errs and not csv_errs and not json_errs and not cdx_errs and owasp_asi_ok and tag_parity_ok and issuer_parity_ok
    payload: dict[str, object] = {
        "version": TOOL_VERSION,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_supported": py_ok,
        "py_typed_lf_ok": py_typed_ok,
        "rules_count": len(RULES),
        "supported_harnesses_count": len(SUPPORTED_HARNESSES),
        "tracked_retirements": len(MODEL_RETIREMENTS),
        "sarif_schema_ok": not sarif_errs,
        "codex_csv_schema_ok": not csv_errs,
        "codex_json_schema_ok": not json_errs,
        "cyclonedx_schema_ok": not cdx_errs,
        "owasp_asi_coverage_ok": owasp_asi_ok,
        "unicode_tag_parity_ok": tag_parity_ok,
        "oauth_issuer_parity_ok": issuer_parity_ok,
        "next_upcoming_retirement": next_ret,
        "ok": ok,
    }
    if opts.format == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        next_txt = f"{next_ret['model']} ({next_ret['date']}, {next_ret['days']}d)" if next_ret else "none"
        sys.stdout.write(
            f"agent-preflight v{TOOL_VERSION} doctor: {'OK' if ok else 'FAIL'}\n"
            f"  Python: {payload['python']} (supported={py_ok})\n"
            f"  py.typed LF: {py_typed_ok}\n"
            f"  Rules loaded: {len(RULES)} | Retirements tracked: {len(MODEL_RETIREMENTS)}\n"
            f"  SARIF 2.1.0 OK: {not sarif_errs} | Codex CSV OK: {not csv_errs} | Codex JSON OK: {not json_errs} | CycloneDX 1.6 OK: {not cdx_errs}\n"
            f"  OWASP ASI 2026 coverage: {owasp_asi_ok} | UnicodeTags={tag_parity_ok} | RFC9207={issuer_parity_ok}\n"
            f"  Next upcoming retirement: {next_txt}\n"
        )
    return 0 if ok else 2


def _build_scan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-preflight",
        description="Offline AI/MCP and API migration checks. Use scan (default) or a command below.",
        epilog="Commands: demo, scan, posture, inventory, lock, verify-lock, audit-mcp, diff-reports, doctor. "
               "Run agent-preflight COMMAND --help for details.",
    )
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--version", action="version", version=f"agent-preflight {TOOL_VERSION}")
    parser.add_argument("--format", choices=("text", "summary", "json", "sarif", "github", "codex-csv", "codex-json", "markdown-pr", "html"), default="text")
    parser.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default=None)
    parser.add_argument("--json-out", default="", help="Write a complete native JSON report for diff-reports.")
    parser.add_argument("--sarif-out", default="", help="Write the complete SARIF report to this file.")
    parser.add_argument("--html-out", default="", help="Write the complete offline HTML report to this file.")
    parser.add_argument("--bundle-out", default="", help="Write all 7 offline audit artifacts into a directory.")
    parser.add_argument("--github-output", default="", help="Append full gate counts and posture to a job output file.")
    parser.add_argument("--baseline", default="", help="Apply an occurrence-aware or legacy baseline file.")
    parser.add_argument("--write-baseline", default="", help="Write the complete unbaselined scan to a baseline.")
    parser.add_argument("--exclude", default="", help="Comma-separated path fragments to skip.")
    parser.add_argument("--disable", default="", help="Comma-separated rule IDs to skip.")
    parser.add_argument("--only-rules", default="", help="Run only these comma-separated rule IDs.")
    parser.add_argument("--max-findings", type=int, default=0, help="Limit stdout details, keeping full gate totals.")
    parser.add_argument("--reference-date", default="", help="Evaluate policy at YYYY-MM-DD (default UTC today).")
    parser.add_argument("--diff", default="", metavar="REF", help="Show findings on tracked lines changed since REF.")
    parser.add_argument("--staged", action="store_true", help="Read the Git index and report only staged changes.")
    parser.add_argument("--verify-deny-diff", default="", metavar="REF", help="Compare Claude deny settings with REF.")
    parser.add_argument("--fix", action="store_true", help="Apply supported codemods to selected files.")
    parser.add_argument("--fix-dry-run", action="store_true", help="Preview supported codemods as a unified diff.")
    parser.add_argument("--allow-model-migrations", action="store_true", help="Opt in to supported model replacements during fixes.")
    parser.add_argument("--verify-codex-schema", action="store_true", help="Validate the Codex export structure offline.")
    parser.add_argument("--no-config", action="store_true", help="Ignore .preflight.json discovery.")
    parser.add_argument("--strict-paths", action="store_true", help="Keep noisy production rules active inside tests/, examples/, benches/, and fixtures/.")
    return parser


def _run_scan_cli(raw_args: Sequence[str]) -> int:
    opts = _build_scan_parser().parse_args(raw_args)
    if opts.max_findings < 0:
        raise ValueError("--max-findings must be non-negative.")
    if opts.staged and opts.diff:
        raise ValueError("Choose one of --staged and --diff.")
    if opts.json_out and (opts.fix or opts.fix_dry_run):
        raise ValueError("--json-out requires a scan. Run it separately from --fix or --fix-dry-run.")
    if opts.fix and opts.fix_dry_run:
        raise ValueError("Choose one of --fix and --fix-dry-run.")
    if opts.baseline and opts.write_baseline:
        raise ValueError("Choose one of --baseline and --write-baseline.")
    project = load_project(opts.no_config, opts.exclude)
    base_dir = project.root
    day = reference_day(opts.reference_date)
    fail_on = opts.fail_on or project.fail_on
    disabled = project.disabled | {seg.strip().upper() for seg in opts.disable.split(",") if seg.strip()}
    only_rules = {seg.strip().upper() for seg in opts.only_rules.split(",") if seg.strip()}
    validate_rules(disabled | only_rules)

    hunk_filter: dict[str, set[int]] | None = None
    if opts.staged or opts.diff:
        hunk_filter = git_diff_hunks(base_dir, opts.diff, opts.staged)

    index = index_entries(base_dir) if opts.staged else None
    context = project.targets(opts.paths, indexed=set(index) if index is not None else None)
    targets = context
    if hunk_filter is not None:
        targets = [
            tgt for tgt in context
            if tgt.is_relative_to(base_dir) and tgt.relative_to(base_dir).as_posix() in hunk_filter
        ]

    sources = read_index(index, context if targets else [], base_dir) if index is not None else None
    if opts.fix or opts.fix_dry_run:
        if sources is not None and any(
            not path.is_file() or path.read_text(encoding="utf-8-sig") != sources[path] for path in targets
        ):
            raise ValueError("Cannot rewrite partially staged files. Review the working tree first.")
        patches = run_codemods(
            targets, apply_changes=opts.fix, allow_model_migrations=opts.allow_model_migrations, root_dir=base_dir,
        )
        for patch in patches:
            sys.stdout.write(patch.diff)
        print(f"{'Applied' if opts.fix else 'Previewed'} {sum(p.changes for p in patches)} edit(s) across {len(patches)} file(s).", file=sys.stderr)
        return 0

    report = scan_files(
        targets, base_dir, project.retirements, disabled=disabled, only_rules=only_rules,
        hunk_filter=hunk_filter, verify_deny_diff=opts.verify_deny_diff, strict_paths=opts.strict_paths,
        reference_date=day, context=context if targets else [], sources=sources,
    )
    if report.errors:
        raise ValueError(" ".join(report.errors))

    baseline_json = ""
    baseline_input: Path | None = None
    if opts.write_baseline:
        baseline_json = json.dumps(build_baseline(report), indent=2) + "\n"
    elif opts.baseline or project.baseline:
        bp = Path(opts.baseline) if opts.baseline else base_dir / project.baseline
        if not bp.is_file() and opts.baseline:
            bp = base_dir / opts.baseline
        baseline_input = bp
        try:
            report = apply_baseline(report, json.loads(bp.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) else str(exc)
            raise ValueError(f"Invalid baseline '{bp.name}': {reason}") from exc

    details = limit_details(report, opts.max_findings)
    need_rich = bool(opts.json_out or opts.html_out or opts.bundle_out or opts.github_output or opts.format in ("html", "json"))
    chains = correlate_attack_chains(report, repo_root=base_dir) if need_rich else []
    posture = compute_asi_posture(report, chain_count=len(chains)) if need_rich else None

    inv_for_extras = build_inventory(
        targets, root_dir=base_dir, extra_retirements=project.retirements, reference_date=day, sources=sources,
    ) if (opts.html_out or opts.bundle_out or opts.format == "html") else None
    artifacts = build_artifacts(
        report, base_dir, inv_for_extras, chains, posture,
        bundle=bool(opts.bundle_out),
        sarif=bool(opts.sarif_out or (opts.format == "sarif" and details is report)),
        html=bool(opts.html_out or (opts.format == "html" and details is report)),
    )

    scope = "staged" if opts.staged else ("diff" if opts.diff else "full")
    native_json = scan_json(report, report, chains, posture, day.isoformat(), scope) if opts.json_out else ""
    output_str = ""
    if opts.format == "text":
        output_str = _format_text(report, details)
    elif opts.format == "summary":
        output_str = format_summary(report)
    elif opts.format == "json":
        if details is report and opts.json_out:
            output_str = native_json
        else:
            output_str = scan_json(report, details, chains, posture, day.isoformat(), scope)
    elif opts.format == "sarif":
        output_str = artifacts["report.sarif"] if details is report else sarif_to_json(
            build_sarif_report(details, repo_root=base_dir)
        )
    elif opts.format == "github":
        output_str = format_github_annotations(details, repo_root=base_dir)
    elif opts.format == "codex-csv":
        output_str = build_codex_csv(details, repo_root=base_dir)
        if opts.verify_codex_schema:
            schema_errs = validate_codex_csv(output_str)
            if schema_errs:
                for err_msg in schema_errs:
                    print(f"codex-csv schema error: {err_msg}", file=sys.stderr)
                return 2
    elif opts.format == "codex-json":
        codex_doc = build_codex_findings_json(details, repo_root=base_dir)
        if opts.verify_codex_schema:
            schema_errs = validate_codex_findings_json(codex_doc)
            if schema_errs:
                for err_msg in schema_errs:
                    print(f"codex-json schema error: {err_msg}", file=sys.stderr)
                return 2
        output_str = json.dumps(codex_doc, indent=2) + "\n"
    elif opts.format == "markdown-pr":
        output_str = format_markdown_pr(report, repo_root=base_dir, limit=opts.max_findings)
    elif opts.format == "html":
        output_str = artifacts["report.html"] if details is report else render_html_report(
            report, inventory=inv_for_extras, chains=chains, posture=posture, repo_root=base_dir,
            limit=opts.max_findings,
        )

    if opts.verify_codex_schema and not opts.bundle_out and opts.format not in ("codex-csv", "codex-json"):
        all_errs = validate_codex_csv(build_codex_csv(report, repo_root=base_dir)) + validate_codex_findings_json(build_codex_findings_json(report, repo_root=base_dir))
        if all_errs:
            for err_msg in all_errs:
                print(f"codex schema error: {err_msg}", file=sys.stderr)
            return 2

    write_artifacts(
        artifacts, bundle_out=opts.bundle_out,
        sidecars={
            "report.sarif": (opts.sarif_out, artifacts.get("report.sarif", "")),
            "report.html": (opts.html_out, artifacts.get("report.html", "")),
            "report.json": (opts.json_out, native_json),
            "baseline": (opts.write_baseline, baseline_json),
        },
        github_output=opts.github_output, inputs=context, baseline_input=baseline_input,
    )
    if opts.github_output:
        _write_github_output(opts.github_output, report, posture=posture)
    sys.stdout.write(output_str)
    return 1 if report.has_failures(fail_on) else 0


def _dispatch(argv: Sequence[str] | None = None) -> int:
    """Dispatch a subcommand, defaulting to a scan."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] in _SUBCOMMANDS:
        sub = raw[0]
        rest = raw[1:]
        if sub == "demo":
            return _run_demo_cli(rest)
        if sub == "posture":
            return _run_posture_cli(rest)
        if sub == "inventory":
            return _run_inventory_cli(rest)
        if sub == "audit-mcp":
            return _run_audit_mcp_cli(rest)
        if sub == "lock":
            return _run_lock_cli(rest)
        if sub == "verify-lock":
            return _run_verify_lock_cli(rest)
        if sub == "diff-reports":
            return _run_diff_reports_cli(rest)
        if sub == "doctor":
            return _run_doctor_cli(rest)
        return _run_scan_cli(rest)
    return _run_scan_cli(raw)


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0 on success, 1 on a policy failure and 2 on a command or input error."""
    try:
        if argv is None and isinstance(sys.stdout, io.TextIOWrapper) and not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        return _dispatch(argv)
    except (OSError, ValueError, RecursionError) as exc:
        if isinstance(exc, OSError):
            name = Path(exc.filename).name if exc.filename else "file"
            message = f"{name}: {exc.strerror}"
        elif isinstance(exc, RecursionError):
            message = "Input nesting exceeds the parser's limit."
        else:
            message = str(exc)
        print(f"agent-preflight error: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
