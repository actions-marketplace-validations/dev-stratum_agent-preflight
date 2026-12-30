"""Run the existing language scanners under a common project and path policy."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import replace
from datetime import date
from pathlib import Path

from agent_preflight.agent_lock import check_deleted_deny_rules
from agent_preflight.dep_scanner import is_python_dep_target, scan_python_mcp_dependencies
from agent_preflight.extra_lang_scanner import is_extra_lang_target, scan_extra_language_source
from agent_preflight.harness_scanner import is_harness_target, scan_harness_source
from agent_preflight.import_graph import ProjectSymbolGraph
from agent_preflight.manifest_scanner import is_manifest_target, scan_manifest_source, scan_mcp_dependency_manifest
from agent_preflight.models import Category, Finding, ScanReport, Severity
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.project import _GO_EXTS, _JS_EXTS, _PY_EXTS, _RS_EXTS
from agent_preflight.py_scanner import scan_python_source
from agent_preflight.reporting import portable_path, public_finding
from agent_preflight.rules import is_non_production_path


def _compute_finding_hash(item: Finding, base_dir: Path) -> str:
    rel = portable_path(item.file_path, base_dir)
    return hashlib.sha256(f"{item.rule_id}|{rel}|{item.snippet.strip()}".encode("utf-8")).hexdigest()


def scan_files(
    targets: list[Path],
    base_dir: Path,
    custom_retirements: dict[str, tuple[str, str, str]],
    *,
    disabled: set[str] | None = None,
    only_rules: set[str] | None = None,
    hunk_filter: dict[str, set[int]] | None = None,
    verify_deny_diff: str = "",
    strict_paths: bool = False,
    reference_date: date | None = None,
    context: list[Path] | None = None,
    sources: dict[Path, str] | None = None,
) -> ScanReport:
    dis = disabled or set()
    only = only_rules or set()
    graph = ProjectSymbolGraph.build(context if context is not None else targets, root_dir=base_dir, sources=sources)
    path_filtered: Counter[str] = Counter()
    path_downgraded: Counter[str] = Counter()
    all_findings: list[Finding] = []
    suppressed_total = 0
    errors: list[str] = []

    if verify_deny_diff and "APF307" not in dis and (not only or "APF307" in only):
        deny_hits, deny_err = check_deleted_deny_rules(base_dir, verify_deny_diff, staged=sources is not None)
        if deny_err is not None:
            errors.append(deny_err)
        for dh in deny_hits:
            removed_raw = dh.get("removed_deny_rules")
            removed_list = [str(x) for x in removed_raw] if isinstance(removed_raw, list) else []
            deny_item = Finding(
                rule_id="APF307",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message=f"{len(removed_list)} protective permissions.deny rule(s) removed from settings.",
                file_path=str(dh.get("file", ".claude/settings.json")),
                line=1,
                snippet=", ".join(removed_list),
                remediation="Restore removed deny rules unless explicitly approved by security owners.",
                cwe_id="CWE-276",
                confidence="high",
                reachability="config",
            )
            deny_item = replace(deny_item, fingerprint=_compute_finding_hash(deny_item, base_dir))
            all_findings.append(public_finding(deny_item, base_dir, set()))

    for tgt in targets:
        try:
            raw_src = sources[tgt] if sources is not None else tgt.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            errors.append(f"Cannot read {portable_path(str(tgt), base_dir)} ({exc.strerror}).")
            continue
        file_label = tgt.as_posix()
        ext = tgt.suffix.lower()
        file_findings: list[Finding] = []
        file_suppressed = 0
        str_vars, num_vars, callee_sums = graph.resolve_for_file(tgt)

        if ext in _PY_EXTS:
            file_findings, file_suppressed = scan_python_source(
                raw_src, file_label, initial_str_vars=str_vars, initial_num_vars=num_vars,
                callee_summaries=callee_sums, extra_retirements=custom_retirements,
                reference_date=reference_date,
            )
        elif ext in _JS_EXTS or ext in _GO_EXTS or ext in _RS_EXTS:
            lang = "js" if ext in _JS_EXTS else ("go" if ext in _GO_EXTS else "rs")
            file_findings, file_suppressed = scan_clike_source(
                raw_src, file_label, lang=lang, initial_str_vars=str_vars, initial_num_vars=num_vars,
                callee_summaries=callee_sums, extra_retirements=custom_retirements,
                reference_date=reference_date,
            )
        elif is_extra_lang_target(tgt):
            file_findings = scan_extra_language_source(raw_src, file_label, extra_retirements=custom_retirements, reference_date=reference_date)
        elif tgt.name.lower() == "package.json":
            file_findings = scan_mcp_dependency_manifest(raw_src, file_label)
        elif is_python_dep_target(tgt):
            file_findings = scan_python_mcp_dependencies(raw_src, file_label)
        elif is_harness_target(tgt):
            file_findings = scan_harness_source(raw_src, file_label, extra_retirements=custom_retirements, reference_date=reference_date)
        elif is_manifest_target(tgt):
            file_findings = scan_manifest_source(
                raw_src, file_label, extra_retirements=custom_retirements, reference_date=reference_date,
            )

        suppressed_total += file_suppressed
        rel = portable_path(file_label, base_dir)
        non_prod = not strict_paths and is_non_production_path(rel)
        sensitive_lines = {f.line for f in file_findings if f.rule_id == "APF302" or f.cwe_id == "CWE-798"}
        for item in file_findings:
            if item.rule_id in dis or (only and item.rule_id not in only):
                continue
            if hunk_filter is not None:
                changed = hunk_filter.get(rel, set())
                if not any(ln in changed for ln in range(item.line, item.resolved_end_line + 1)):
                    continue
            if non_prod and not item.suppression_expired:
                if item.rule_id in ("APF102", "APF103", "APF104", "APF203", "APF305") or (
                    item.rule_id == "APF306" and "CVE-" not in item.message
                ):
                    path_filtered[item.rule_id] += 1
                    continue
                if item.rule_id == "APF302":
                    path_downgraded[item.rule_id] += 1
                    item = replace(
                        item, severity=Severity.NOTE,
                        uncertainty="Inside test/example/fixture path. Confirm whether this is a real credential.",
                    )
            item = replace(item, fingerprint=_compute_finding_hash(item, base_dir))
            all_findings.append(public_finding(item, base_dir, sensitive_lines))

    all_findings.sort(key=lambda f: (f.file_path, f.line, f.rule_id, f.column, f.message, f.remediation))
    return ScanReport(
        findings=all_findings, files_scanned=len(targets) - len(errors), suppressed_count=suppressed_total,
        errors=errors, expired_suppressions=sum(f.suppression_expired for f in all_findings),
        path_filtered=dict(sorted(path_filtered.items())), path_downgraded=dict(sorted(path_downgraded.items())),
    )
