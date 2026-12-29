"""Occurrence-aware scan policy, baselines and concise review summaries."""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, replace

from agent_preflight.models import SEVERITY_RANK, TOOL_VERSION, Finding, ScanReport, Severity
from agent_preflight.rules import RULES

_DIGEST = re.compile(r"[0-9a-f]{64}")
_RETIREMENT_TARGET = re.compile(r"^(?:Model|Endpoint) '[^']+'")
_BASELINE_SCHEMA = "2.0"


def diagnostic_key(rule_id: str, fingerprint: str, message: str) -> str:
    """Distinguish checks sharing a rule and source line while ignoring countdown text."""
    detail = message.partition(" [EXPIRED suppression")[0]
    if rule_id == "APF001":
        match = _RETIREMENT_TARGET.match(detail)
        detail = match.group() if match else ""
    elif rule_id == "APF007" and "ultrafast" in detail:
        detail = "ultrafast"
    return hashlib.sha256(f"{fingerprint}|{detail}".encode("utf-8")).hexdigest()


def _key(item: Finding) -> str:
    return diagnostic_key(item.rule_id, item.fingerprint, item.message)


def build_baseline(report: ScanReport) -> dict[str, object]:
    """Store counts and severity without copying source text, messages or paths."""
    if report.truncated_count or report.errors:
        raise ValueError("Cannot write a baseline from an incomplete scan.")
    counts = Counter(
        (_key(item), item.severity.value) for item in report.findings
        if not item.suppression_expired
    )
    return {
        "schemaVersion": _BASELINE_SCHEMA,
        "version": TOOL_VERSION,
        "entries": [
            {"key": key, "severity": severity, "count": count}
            for (key, severity), count in sorted(counts.items())
        ],
    }


def _read_baseline(doc: object) -> tuple[Counter[str], Counter[tuple[str, Severity]]]:
    legacy: Counter[str] = Counter()
    counts: Counter[tuple[str, Severity]] = Counter()
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON object")
    if "schemaVersion" not in doc:
        raw = doc.get("fingerprints")
        if not isinstance(raw, list) or any(not isinstance(v, str) or not _DIGEST.fullmatch(v) for v in raw):
            raise ValueError("expected a list of SHA-256 fingerprints")
        legacy.update(raw)
        return legacy, counts
    if doc["schemaVersion"] != _BASELINE_SCHEMA or not isinstance(doc.get("entries"), list):
        raise ValueError("unsupported schema or missing entries")
    for index, entry in enumerate(doc["entries"]):
        if not isinstance(entry, dict):
            raise ValueError(f"expected an object at entries[{index}]")
        key, level, count = entry.get("key"), entry.get("severity"), entry.get("count")
        if not isinstance(key, str) or not _DIGEST.fullmatch(key):
            raise ValueError(f"invalid key at entries[{index}]")
        if not isinstance(level, str) or level not in ("error", "warning", "note"):
            raise ValueError(f"invalid severity at entries[{index}]")
        if type(count) is not int or count < 1:
            raise ValueError(f"invalid count at entries[{index}]")
        counts[key, Severity(level)] += count
    return legacy, counts


def apply_baseline(report: ScanReport, doc: object) -> ScanReport:
    """Spend each acknowledgement at most once and never hide an escalation."""
    legacy, counts = _read_baseline(doc)
    kept: list[Finding] = []
    for item in report.findings:
        if item.suppression_expired:
            kept.append(item)
            continue
        if legacy[item.fingerprint] > 0:
            legacy[item.fingerprint] -= 1
            continue
        key = _key(item)
        for level in (Severity.NOTE, Severity.WARNING, Severity.ERROR):
            if SEVERITY_RANK[level] >= SEVERITY_RANK[item.severity] and counts[key, level] > 0:
                counts[key, level] -= 1
                break
        else:
            kept.append(item)
    removed = report.total_count - len(kept)
    return replace(
        report, findings=kept, suppressed_count=report.suppressed_count + removed,
        baseline_suppressed_count=report.baseline_suppressed_count + removed,
    )


def limit_details(report: ScanReport, limit: int) -> ScanReport:
    """Keep a representative per rule within each severity before filling repeats."""
    if limit <= 0 or report.total_count <= limit:
        return report
    rounds: Counter[tuple[Severity, str]] = Counter()

    def priority(item: Finding) -> tuple[int, int]:
        key = (item.severity, item.rule_id)
        rounds[key] += 1
        return -SEVERITY_RANK[item.severity], rounds[key]

    items = sorted(report.findings, key=priority)[:limit]
    return replace(report, findings=items, truncated_count=report.total_count - limit)


@dataclass(frozen=True)
class RuleSummary:
    """One row per rule, with a representative location at its highest severity."""

    rule_id: str
    errors: int
    warnings: int
    notes: int
    files: int
    example: str

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id, "error_count": self.errors, "warning_count": self.warnings,
            "note_count": self.notes, "files": self.files, "example": self.example,
        }


def summarize_rules(report: ScanReport) -> list[RuleSummary]:
    """Summarize all actionable occurrences, independent of the display limit."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for item in report.findings:
        groups[item.rule_id].append(item)
    rows = []
    for rule_id, items in groups.items():
        counts = Counter(item.severity for item in items)
        example = max(items, key=lambda f: SEVERITY_RANK[f.severity])
        rows.append(RuleSummary(
            rule_id, counts[Severity.ERROR], counts[Severity.WARNING], counts[Severity.NOTE],
            len({item.file_path for item in items}), f"{example.file_path}:{example.line}",
        ))
    return sorted(rows, key=lambda r: (-r.errors, -r.warnings, -r.notes, r.rule_id))


def format_summary(report: ScanReport) -> str:
    """Render the full scan in a bounded number of lines."""
    lines = [
        f"{report.files_scanned} files scanned | {report.error_count} errors | "
        f"{report.warning_count} warnings | {report.note_count} notes",
        f"{report.suppressed_count - report.baseline_suppressed_count} inline | "
        f"{report.baseline_suppressed_count} baseline | {report.expired_suppressions} expired | "
        f"{sum(report.path_filtered.values())} filtered by path | "
        f"{sum(report.path_downgraded.values())} downgraded by path",
    ]
    if report.findings:
        lines.extend(["", "Rule     Errors  Warnings  Notes  Files  Example"])
    for row in summarize_rules(report):
        meta = RULES.get(row.rule_id)
        label = f"  ({meta.name})" if meta else ""
        lines.append(
            f"{row.rule_id:<7} {row.errors:>6}  {row.warnings:>8}  {row.notes:>5}  "
            f"{row.files:>5}  {row.example}{label}"
        )
    return "\n".join(lines) + "\n"
