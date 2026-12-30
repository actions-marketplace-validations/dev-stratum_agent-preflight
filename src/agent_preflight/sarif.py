"""SARIF 2.1.0 (with OWASP ASI tags), offline Codex Security CSV/JSON exporters, and PR markdown."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterator

from agent_preflight.models import TOOL_VERSION, Finding, ScanReport, Severity
from agent_preflight.owasp_asi import map_rule_to_asi
from agent_preflight.reporting import markdown_cell, portable_path
from agent_preflight.rules import RULES
from agent_preflight.triage import diagnostic_key, limit_details, summarize_rules

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
CODEX_FINDINGS_SCHEMA_URL = "https://openai.com/codex-security/schemas/findings.schema.json"

CODEX_CSV_HEADERS: tuple[str, ...] = (
    "occurrence_id",
    "finding_id",
    "title",
    "summary",
    "severity",
    "confidence",
    "status",
    "close_reason",
    "note",
    "remediation",
    "path",
    "start_line",
    "end_line",
)

_SCAN_ID_RE = re.compile(r"^cs_[a-f0-9]{24}$")
_FINDING_ID_RE = re.compile(r"^csf_[a-f0-9]{24}$")
_OCCURRENCE_ID_RE = re.compile(r"^occ_[a-f0-9]{24}$")
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
_FINGERPRINT_RE = re.compile(r"^codex-security/v1:sha256:[a-f0-9]{64}$")
_ALLOWED_CODEX_SEVERITY: frozenset[str] = frozenset({"critical", "high", "medium", "low", "informational"})
_ALLOWED_CODEX_CONFIDENCE: frozenset[str] = frozenset({"high", "medium", "low"})
_ALLOWED_CODEX_STATUS: frozenset[str] = frozenset({"open", "closed", "resolved", "dismissed"})
_CRITICAL_CWES: frozenset[str] = frozenset({"CWE-78", "CWE-94", "CWE-89", "CWE-798", "CWE-77"})


def _artifact_uri(path: str) -> str:
    """Percent-encode path bytes without URL or network libraries."""
    safe = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"
    return "".join(chr(b) if b in safe else f"%{b:02X}" for b in path.encode("utf-8"))


def _sha256_hex(material: str) -> str:
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _finding_fingerprint(item: Finding, rel_path: str) -> str:
    if item.fingerprint:
        return item.fingerprint
    return _sha256_hex(f"{item.rule_id}|{rel_path}|{item.snippet.strip()}")


def _codex_anchor(item: Finding, rel_path: str, key: str) -> str:
    path_slug = re.sub(r"[^a-z0-9._/-]+", "-", rel_path.lower()).strip("-./") or "file"
    evidence_hash = key[:24]
    raw_anchor = f"{item.rule_id.lower()}/{path_slug}/{evidence_hash}"
    clean_anchor = re.sub(r"[^a-z0-9._/-]+", "-", raw_anchor).strip("-./")
    return clean_anchor or item.rule_id.lower()


def _identities(report: ScanReport, root: Path | None) -> Iterator[tuple[Finding, str, str, str]]:
    """Generate stable diagnostic identities and a distinct hash for each occurrence."""
    seen: Counter[str] = Counter()
    for item in report.findings:
        path = portable_path(item.file_path, root)
        key = diagnostic_key(item.rule_id, _finding_fingerprint(item, path), item.message)
        seen[key] += 1
        yield item, path, key, _sha256_hex(f"{key}|{seen[key]}")


def _codex_ids(item: Finding, rel_path: str, key: str, occurrence: str) -> tuple[str, str, str, str]:
    rule_slug = f"agent-preflight/{item.rule_id.lower()}"
    anchor = _codex_anchor(item, rel_path, key)
    fp_hex = _sha256_hex(f"{rule_slug}|{rel_path}|{anchor}")
    finding_hex = _sha256_hex(f"finding|{rule_slug}|{rel_path}|{anchor}")[:24]
    occ_hex = _sha256_hex(f"occ|{rule_slug}|{rel_path}|{item.line}|{item.column}|{occurrence}")[:24]
    return (f"csf_{finding_hex}", f"occ_{occ_hex}", anchor, f"codex-security/v1:sha256:{fp_hex}")


def _codex_severity(item: Finding) -> str:
    if item.severity == Severity.ERROR:
        return "critical" if item.cwe_id in _CRITICAL_CWES else "high"
    if item.severity == Severity.WARNING:
        return "medium"
    return "low"


def _codex_confidence(item: Finding) -> tuple[str, str]:
    level = item.confidence.strip().lower()
    if level not in _ALLOWED_CODEX_CONFIDENCE:
        level = "medium"
    if item.taint_hops:
        rationale = f"Static analysis linked {len(item.taint_hops)} flow steps. Confirm runtime reachability."
    elif level == "high":
        rationale = "Deterministic AST, token, or structured-config rule match."
    else:
        rationale = "Static heuristic match. Confirm runtime reachability."
    return (level, rationale)


def _sarif_level(sev: Severity) -> str:
    return "error" if sev == Severity.ERROR else ("warning" if sev == Severity.WARNING else "note")


def _security_severity(item: Finding) -> str:
    if item.severity == Severity.ERROR:
        return "9.0" if item.cwe_id in _CRITICAL_CWES else "7.5"
    return "5.5" if item.severity == Severity.WARNING else "2.5"


def build_sarif_report(report: ScanReport, repo_root: Path | None = None) -> dict[str, object]:
    """Build a SARIF 2.1.0 report including multi-file codeFlows and OWASP ASI 2026 tags."""
    rules_out: list[dict[str, object]] = []
    for meta in sorted(RULES.values(), key=lambda r: r.rule_id):
        tags = ["ai", "agent-preflight", meta.category.value]
        if meta.cwe_id:
            tags.append(f"external/cwe/{meta.cwe_id.lower()}")
        for asi_id in map_rule_to_asi(meta.rule_id):
            tags.append(f"external/owasp-asi/{asi_id.lower()}")
        rules_out.append({
            "id": meta.rule_id,
            "name": meta.name,
            "shortDescription": {"text": meta.short_description},
            "helpUri": meta.help_uri,
            "defaultConfiguration": {"level": _sarif_level(meta.default_severity)},
            "properties": {
                "tags": tags,
                "precision": meta.confidence,
                "security-severity": "7.5" if meta.default_severity == Severity.ERROR else (
                    "5.5" if meta.default_severity == Severity.WARNING else "2.5"
                ),
            },
        })

    results_out: list[dict[str, object]] = []
    for item, rel_path, _key, fp in _identities(report, repo_root):
        res_obj: dict[str, object] = {
            "ruleId": item.rule_id,
            "level": _sarif_level(item.severity),
            "message": {"text": item.message + (f" Remediation: {item.remediation}" if item.remediation else "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(rel_path), "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": item.line,
                        "startColumn": max(1, item.column),
                        "endLine": item.resolved_end_line,
                    },
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {
                "security-severity": _security_severity(item),
                "confidence": item.confidence,
                "cwe": item.cwe_id or "",
                "owasp_asi": list(map_rule_to_asi(item.rule_id)),
                "reachability": item.resolved_reachability,
                "uncertainty": item.uncertainty,
                "verify_command": item.verify_command,
            },
        }
        if item.taint_hops:
            thread_locs: list[dict[str, object]] = []
            for hop in item.taint_hops:
                hop_rel = portable_path(hop.file_path, repo_root)
                thread_locs.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _artifact_uri(hop_rel), "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": max(1, hop.line), "startColumn": 1},
                        },
                        "message": {"text": f"{hop.role}: {hop.symbol}"},
                    }
                })
            res_obj["codeFlows"] = [{"threadFlows": [{"locations": thread_locs}]}]
        results_out.append(res_obj)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "agent-preflight",
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/dev-stratum/agent-preflight",
                    "rules": rules_out,
                }
            },
            "results": results_out,
        }],
    }


def validate_sarif_report(doc: dict[str, object]) -> list[str]:
    """Check the subset emitted by this tool, including location and identity invariants."""
    runs = doc.get("runs")
    if doc.get("version") != SARIF_VERSION or not isinstance(runs, list) or len(runs) != 1:
        return ["Expected a SARIF 2.1.0 document with one run."]
    run = runs[0]
    if not isinstance(run, dict) or not isinstance(run.get("results"), list):
        return ["Expected a run with a results list."]
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    rules = driver.get("rules") if isinstance(driver, dict) else None
    if not isinstance(rules, list) or not all(
        isinstance(rule, dict) and isinstance(rule.get("id"), str) and rule["id"] for rule in rules
    ):
        return ["Expected a list of SARIF rules with non-empty IDs."]
    ids = {rule["id"] for rule in rules}
    errors: list[str] = []
    if len(ids) != len(rules):
        errors.append("Duplicate SARIF rule IDs.")
    seen: set[str] = set()
    for index, row in enumerate(run["results"]):
        label = f"results[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object.")
            continue
        rid = row.get("ruleId")
        if not isinstance(rid, str) or rid not in ids or row.get("level") not in ("note", "warning", "error"):
            errors.append(f"{label} must reference a known rule and level.")
        message = row.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("text"), str) or not message["text"].strip():
            errors.append(f"{label} needs a message.")
        fingerprints = row.get("partialFingerprints")
        fp = fingerprints.get("primaryLocationLineHash") if isinstance(fingerprints, dict) else None
        if not isinstance(fp, str) or not fp or fp in seen:
            errors.append(f"{label} needs a distinct primary location fingerprint.")
        else:
            seen.add(fp)
        locations = row.get("locations")
        first = locations[0] if isinstance(locations, list) and locations else None
        loc = first.get("physicalLocation") if isinstance(first, dict) else None
        region = loc.get("region") if isinstance(loc, dict) else None
        artifact = loc.get("artifactLocation") if isinstance(loc, dict) else None
        uri = artifact.get("uri") if isinstance(artifact, dict) else None
        if not isinstance(uri, str) or not re.fullmatch(r"(?:[a-zA-Z0-9._~/-]|%[0-9A-F]{2})+", uri):
            errors.append(f"{label} needs an encoded artifact URI.")
        if not isinstance(region, dict) or not all(
            type(region.get(key)) is int and region[key] > 0 for key in ("startLine", "startColumn", "endLine")
        ) or region["startLine"] > region["endLine"]:
            errors.append(f"{label} has an invalid region.")
    return errors


def sarif_to_json(sarif_doc: dict[str, object]) -> str:
    """Serialize a SARIF document with stable indentation."""
    return json.dumps(sarif_doc, indent=2, sort_keys=False) + "\n"


def build_codex_findings_json(report: ScanReport, repo_root: Path | None = None) -> dict[str, object]:
    """Build a JSON payload conforming to openai/codex-security findings.schema.json v1.0."""
    items: list[dict[str, object]] = []
    primary_fps: list[str] = []
    for item, rel_path, key, occurrence in _identities(report, repo_root):
        csf_id, occ_id, anchor, primary_fp = _codex_ids(item, rel_path, key, occurrence)
        primary_fps.append(primary_fp)
        meta = RULES.get(item.rule_id)
        title = meta.short_description if meta is not None else item.rule_id
        conf_level, conf_rationale = _codex_confidence(item)
        cwe_list: list[str] = [item.cwe_id] if item.cwe_id else []
        items.append({
            "findingId": csf_id,
            "occurrenceId": occ_id,
            "ruleId": f"agent-preflight/{item.rule_id.lower()}",
            "identity": {"anchor": anchor},
            "title": title,
            "summary": item.message,
            "severity": {"level": _codex_severity(item)},
            "confidence": {"level": conf_level, "rationale": conf_rationale},
            "taxonomy": {"category": item.category.value, "cwe": cwe_list},
            "fingerprints": {"algorithm": "codex-security/v1", "primary": primary_fp},
            "locations": [{
                "path": rel_path,
                "startLine": max(1, item.line),
                "endLine": max(1, item.resolved_end_line),
            }],
            "remediation": item.remediation or "Review flagged call and apply the safe API or sanitizer.",
        })
    scan_hex = _sha256_hex("|".join(sorted(primary_fps)) if primary_fps else "empty-scan")[:24]
    return {
        "documentType": "codex-security.findings",
        "schemaVersion": "1.0",
        "scanId": f"cs_{scan_hex}",
        "findings": items,
    }


def validate_codex_findings_json(doc: dict[str, object]) -> list[str]:
    """Validate a Codex Security findings JSON dictionary against v1.0 schema constraints."""
    errs: list[str] = []
    if doc.get("documentType") != "codex-security.findings":
        errs.append("documentType must equal 'codex-security.findings'")
    if doc.get("schemaVersion") != "1.0":
        errs.append("schemaVersion must equal '1.0'")
    scan_id = doc.get("scanId")
    if scan_id is not None and (not isinstance(scan_id, str) or not _SCAN_ID_RE.match(scan_id)):
        errs.append(f"scanId invalid: {scan_id!r}")
    findings_raw = doc.get("findings")
    if not isinstance(findings_raw, list):
        errs.append("findings must be a list")
        return errs
    seen: set[str] = set()
    for idx, entry in enumerate(findings_raw):
        if not isinstance(entry, dict):
            errs.append(f"findings[{idx}] must be an object")
            continue
        fid = entry.get("findingId")
        if not isinstance(fid, str) or not _FINDING_ID_RE.match(fid):
            errs.append(f"findings[{idx}].findingId invalid: {fid!r}")
        oid = entry.get("occurrenceId")
        if not isinstance(oid, str) or not _OCCURRENCE_ID_RE.match(oid):
            errs.append(f"findings[{idx}].occurrenceId invalid: {oid!r}")
        elif oid in seen:
            errs.append(f"findings[{idx}] duplicate occurrenceId")
        else:
            seen.add(oid)
        rid = entry.get("ruleId")
        if not isinstance(rid, str) or not _RULE_ID_RE.match(rid):
            errs.append(f"findings[{idx}].ruleId invalid: {rid!r}")
        ident = entry.get("identity")
        if not isinstance(ident, dict) or not isinstance(ident.get("anchor"), str) or not _RULE_ID_RE.match(ident["anchor"]):
            errs.append(f"findings[{idx}].identity.anchor invalid")
        for req_str in ("title", "summary", "remediation"):
            val = entry.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errs.append(f"findings[{idx}].{req_str} must be non-empty string")
        sev = entry.get("severity")
        if not isinstance(sev, dict) or not isinstance(sev.get("level"), str) or sev.get("level") not in _ALLOWED_CODEX_SEVERITY:
            errs.append(f"findings[{idx}].severity.level invalid")
        conf = entry.get("confidence")
        if (
            not isinstance(conf, dict) or not isinstance(conf.get("level"), str)
            or conf.get("level") not in _ALLOWED_CODEX_CONFIDENCE or not isinstance(conf.get("rationale"), str)
        ):
            errs.append(f"findings[{idx}].confidence invalid")
        tax = entry.get("taxonomy")
        if not isinstance(tax, dict) or not isinstance(tax.get("category"), str) or not isinstance(tax.get("cwe"), list):
            errs.append(f"findings[{idx}].taxonomy invalid")
        fp = entry.get("fingerprints")
        if not isinstance(fp, dict) or fp.get("algorithm") != "codex-security/v1" or not isinstance(fp.get("primary"), str) or not _FINGERPRINT_RE.match(fp["primary"]):
            errs.append(f"findings[{idx}].fingerprints invalid")
        locs = entry.get("locations")
        if not isinstance(locs, list) or not locs:
            errs.append(f"findings[{idx}].locations must be non-empty list")
        else:
            for l_idx, loc in enumerate(locs):
                if (
                    not isinstance(loc, dict)
                    or not isinstance(loc.get("path"), str)
                    or not loc["path"].strip()
                    or type(loc.get("startLine")) is not int
                    or type(loc.get("endLine")) is not int
                    or loc["startLine"] < 1
                    or loc["endLine"] < loc["startLine"]
                ):
                    errs.append(f"findings[{idx}].locations[{l_idx}] invalid")
    return errs


def build_codex_csv(report: ScanReport, repo_root: Path | None = None) -> str:
    """Build live openai/codex-security 13-column Cloud CSV output."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CODEX_CSV_HEADERS)
    for item, rel_path, key, occurrence in _identities(report, repo_root):
        csf_id, occ_id, _anchor, _fp = _codex_ids(item, rel_path, key, occurrence)
        meta = RULES.get(item.rule_id)
        title = meta.short_description if meta is not None else item.rule_id
        conf_level, _ = _codex_confidence(item)
        note_parts = [f"rule={item.rule_id}"]
        if item.cwe_id:
            note_parts.append(f"cwe={item.cwe_id}")
        writer.writerow([
            occ_id,
            csf_id,
            title,
            item.message,
            _codex_severity(item),
            conf_level,
            "open",
            "",
            "; ".join(note_parts),
            item.remediation or "Review flagged call and apply the safe API or sanitizer.",
            rel_path,
            str(max(1, item.line)),
            str(max(1, item.resolved_end_line)),
        ])
    return buf.getvalue()


def validate_codex_csv(csv_text: str) -> list[str]:
    """Validate CSV text against the live openai/codex-security 13-column schema."""
    errs: list[str] = []
    try:
        rows = list(csv.reader(io.StringIO(csv_text, newline=""), strict=True))
    except csv.Error:
        return ["CSV output is malformed"]
    if not rows:
        return ["CSV output is empty"]
    if tuple(rows[0]) != CODEX_CSV_HEADERS:
        errs.append(f"CSV headers mismatch: got {tuple(rows[0])!r}, expected {CODEX_CSV_HEADERS!r}")
        return errs
    seen: set[str] = set()
    for row_idx, row in enumerate(rows[1:], start=2):
        if len(row) != len(CODEX_CSV_HEADERS):
            errs.append(f"row {row_idx} has {len(row)} columns (expected {len(CODEX_CSV_HEADERS)})")
            continue
        occ_id, csf_id, title, summary, sev, conf, status, _close, _note, _rem, rel_p, s_line, e_line = row
        if not _OCCURRENCE_ID_RE.match(occ_id):
            errs.append(f"row {row_idx} invalid occurrence_id: {occ_id!r}")
        elif occ_id in seen:
            errs.append(f"row {row_idx} duplicate occurrence_id")
        else:
            seen.add(occ_id)
        if not _FINDING_ID_RE.match(csf_id):
            errs.append(f"row {row_idx} invalid finding_id: {csf_id!r}")
        if not title.strip() or not summary.strip() or not rel_p.strip():
            errs.append(f"row {row_idx} has blank required text field")
        if sev not in _ALLOWED_CODEX_SEVERITY:
            errs.append(f"row {row_idx} invalid severity: {sev!r}")
        if conf not in _ALLOWED_CODEX_CONFIDENCE:
            errs.append(f"row {row_idx} invalid confidence: {conf!r}")
        if status not in _ALLOWED_CODEX_STATUS:
            errs.append(f"row {row_idx} invalid status: {status!r}")
        try:
            start_int = int(s_line)
            end_int = int(e_line)
            if start_int < 1 or end_int < start_int:
                errs.append(f"row {row_idx} invalid line range: {s_line}..{e_line}")
        except ValueError:
            errs.append(f"row {row_idx} non-integer line range: {s_line!r}..{e_line!r}")
    return errs


def _escape_gha_data(raw_val: str) -> str:
    return raw_val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gha_prop(raw_val: str) -> str:
    return _escape_gha_data(raw_val).replace(":", "%3A").replace(",", "%2C")


def format_github_annotations(report: ScanReport, repo_root: Path | None = None) -> str:
    """Format findings as escaped GitHub Actions workflow commands."""
    out_lines: list[str] = []
    for item in report.findings:
        level = "error" if item.severity == Severity.ERROR else ("warning" if item.severity == Severity.WARNING else "notice")
        rel_path = portable_path(item.file_path, repo_root)
        title = _escape_gha_prop(f"{item.rule_id} ({item.category.value})")
        msg = _escape_gha_data(item.message)
        out_lines.append(
            f"::{level} file={_escape_gha_prop(rel_path)},line={item.line},"
            f"endLine={item.resolved_end_line},col={max(1, item.column)},title={title}::{msg}"
        )
    return ("\n".join(out_lines) + "\n") if out_lines else ""


def format_markdown_pr(report: ScanReport, repo_root: Path | None = None, *, limit: int = 0) -> str:
    """Format a compact PR summary comment table in Markdown."""
    if not report.findings:
        return f"### agent-preflight\n\nScanned **{report.files_scanned}** file(s) — **0 findings**.\n"
    lines = [
        "### agent-preflight",
        "",
        (
            f"Scanned **{report.files_scanned}** file(s): "
            f"**{report.error_count}** error(s), **{report.warning_count}** warning(s), **{report.note_count}** note(s)."
        ),
        "",
        "| Severity | Rule | Reach | Location | Summary |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    cap = min(limit, 25) if limit > 0 else 25
    if report.total_count > cap:
        summary = [
            "| Rule | Errors | Warnings | Notes | Files |",
            "| :--- | ---: | ---: | ---: | ---: |",
        ]
        for row in summarize_rules(report):
            summary.append(f"| `{row.rule_id}` | {row.errors} | {row.warnings} | {row.notes} | {row.files} |")
        lines[4:4] = [*summary, "", "#### Selected findings", ""]
    for item in limit_details(report, cap).findings:
        rel_path = markdown_cell(portable_path(item.file_path, repo_root))
        clean_msg = markdown_cell(item.message)
        lines.append(f"| `{item.severity.value}` | `{item.rule_id}` | `{item.resolved_reachability}` | `{rel_path}:{item.line}` | {clean_msg} |")
    remaining = len(report.findings) - cap
    if remaining > 0:
        lines.extend(["", f"_...and {remaining} additional finding(s)._"])
    return "\n".join(lines) + "\n"
