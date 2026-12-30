"""Compare two agent-preflight JSON scan reports to isolate regressions and fixes."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from itertools import chain

from agent_preflight.models import SEVERITY_RANK, Severity
from agent_preflight.reporting import markdown_cell
from agent_preflight.triage import diagnostic_key


@dataclass
class ReportDiffResult:
    """Changes between the previous and current JSON scan reports."""

    new_findings: list[dict[str, object]] = field(default_factory=list)
    resolved_findings: list[dict[str, object]] = field(default_factory=list)
    persistent_count: int = 0
    escalated_findings: list[dict[str, object]] = field(default_factory=list)

    def has_regressions(self, fail_on: str = "note") -> bool:
        """Gate only new or escalated findings at their current severity."""
        normalized = fail_on.strip().lower()
        if normalized == "none":
            return False
        threshold = SEVERITY_RANK[Severity(normalized)]
        return any(_rank(item) >= threshold for item in chain(self.new_findings, self.escalated_findings))

    def to_dict(self) -> dict[str, object]:
        return {
            "new_count": len(self.new_findings),
            "resolved_count": len(self.resolved_findings),
            "persistent_count": self.persistent_count,
            "escalated_count": len(self.escalated_findings),
            "escalated_findings": self.escalated_findings,
            "new_findings": self.new_findings,
            "resolved_findings": self.resolved_findings,
        }


def _check_count(doc: dict[str, object], name: str, expected: int) -> None:
    """Older reports omit some counts. Supplied counts must match every occurrence."""
    count = doc.get(name, expected)
    if type(count) is not int or count != expected:
        raise ValueError(f"Invalid or incomplete report ({name}). Rerun without --max-findings.")


def _group_findings(doc: dict[str, object]) -> dict[str, list[dict[str, object]]]:
    """Reject partial reports instead of treating omitted entries as fixes."""
    findings = doc.get("findings")
    if not isinstance(findings, list) or "documentType" in doc:
        raise ValueError("diff-reports expects native --format json scan reports.")
    if doc.get("errors"):
        raise ValueError("Cannot compare reports containing scan errors.")
    _check_count(doc, "truncated_count", 0)
    _check_count(doc, "total_count", len(findings))
    _check_count(doc, "emitted_count", len(findings))
    counts: Counter[str] = Counter()
    groups: dict[str, list[dict[str, object]]] = defaultdict(list)
    for index, item in enumerate(findings):
        if not isinstance(item, dict) or not all(
            isinstance(item.get(key), str) and item[key].strip() for key in ("rule_id", "file_path")
        ) or item.get("severity") not in ("error", "warning", "note"):
            raise ValueError(f"Invalid native finding at index {index}.")
        line = item.get("line", 1)
        if type(line) is not int or line < 1 or not isinstance(item.get("fingerprint", ""), str):
            raise ValueError(f"Invalid native location or fingerprint at index {index}.")
        fp = str(item.get("fingerprint", "")).strip()
        if not fp:
            fp = f"{item['rule_id']}|{item['file_path']}|{item.get('snippet', '')}"
        key = diagnostic_key(item["rule_id"], fp, str(item.get("message", "")))
        groups[key].append(item)
        counts[item["severity"]] += 1
    for severity in Severity:
        _check_count(doc, f"{severity.value}_count", counts[severity.value])
    return groups


def _rank(item: dict[str, object]) -> int:
    return SEVERITY_RANK[Severity(item["severity"])]


def diff_scan_reports(old_doc: dict[str, object], new_doc: dict[str, object]) -> ReportDiffResult:
    """Match repeated findings one-for-one, including changes of severity."""
    scope = old_doc.get("scan_scope", "full")
    if scope not in ("full", "diff", "staged") or scope != new_doc.get("scan_scope", "full"):
        raise ValueError("Reports must have the same scan_scope (full, diff or staged).")
    old = _group_findings(old_doc)
    new = _group_findings(new_doc)
    delta = ReportDiffResult()
    for key in sorted(old.keys() | new.keys()):
        before = sorted(old.get(key, []), key=_rank, reverse=True)
        after = sorted(new.get(key, []), key=_rank, reverse=True)
        shared = min(len(before), len(after))
        delta.persistent_count += shared
        delta.new_findings.extend(after[shared:])
        delta.resolved_findings.extend(before[shared:])
        for prev, cur in zip(before, after):
            if _rank(cur) > _rank(prev):
                delta.escalated_findings.append({**cur, "previous_severity": prev["severity"]})
    return delta


def format_report_diff_markdown(delta: ReportDiffResult) -> str:
    """Format a scan-report diff as concise Markdown."""
    def location(item: dict[str, object]) -> str:
        return markdown_cell(f"{item['file_path']}:{item.get('line', 1)}")

    lines = [
        "# Scan Report Diff (agent-preflight)",
        "",
        f"- New findings: **{len(delta.new_findings)}**",
        f"- Escalated findings: **{len(delta.escalated_findings)}**",
        f"- Resolved findings: **{len(delta.resolved_findings)}**",
        f"- Persistent findings: **{delta.persistent_count}**",
        "",
    ]
    if delta.escalated_findings:
        lines.extend(["## Escalated", ""])
        for item in delta.escalated_findings:
            lines.append(
                f"- `{markdown_cell(item['rule_id'])}` at `{location(item)}` "
                f"({item['previous_severity']} → {item['severity']})"
            )
        lines.append("")
    if delta.new_findings:
        lines.extend([
            "## New Regressions",
            "",
            "| Severity | Rule | Location | Message |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in delta.new_findings:
            msg = markdown_cell(item.get("message", ""))
            lines.append(
                f"| `{item['severity']}` | `{markdown_cell(item['rule_id'])}` | `{location(item)}` | {msg} |"
            )
        lines.append("")
    if delta.resolved_findings:
        lines.append("## Resolved")
        lines.append("")
        for item in delta.resolved_findings:
            lines.append(f"- `{markdown_cell(item['rule_id'])}` at `{location(item)}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
