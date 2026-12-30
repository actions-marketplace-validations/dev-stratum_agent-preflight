"""Build and validate complete offline audit files independently of stdout limits."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from agent_preflight.attack_chains import AttackChain, format_attack_chains_markdown
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.html_report import render_html_report
from agent_preflight.inventory import InventoryReport, format_inventory_markdown
from agent_preflight.models import TOOL_VERSION, ScanReport
from agent_preflight.owasp_asi import AsiPosture, format_asi_markdown, map_rule_to_asi
from agent_preflight.sarif import (
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    sarif_to_json,
    validate_codex_csv,
    validate_codex_findings_json,
    validate_sarif_report,
)
from agent_preflight.triage import summarize_rules


def scan_json(
    report: ScanReport, details: ScanReport, chains: list[AttackChain],
    posture: AsiPosture | None, reference_date: str, scope: str,
) -> str:
    """Use the same native report schema for stdout and complete saved snapshots."""
    enriched_findings: list[dict[str, object]] = []
    for item in details.findings:
        entry = item.to_dict()
        entry["owasp_asi"] = list(map_rule_to_asi(item.rule_id))
        enriched_findings.append(entry)
    return json.dumps({
        "version": TOOL_VERSION,
        "files_scanned": report.files_scanned,
        "error_count": report.error_count,
        "warning_count": report.warning_count,
        "note_count": report.note_count,
        "suppressed_count": report.suppressed_count,
        "reference_date": reference_date,
        "scan_scope": scope,
        "total_count": report.total_count,
        "emitted_count": details.total_count,
        "truncated_count": details.truncated_count,
        "baseline_suppressed_count": report.baseline_suppressed_count,
        "expired_suppressions": report.expired_suppressions,
        "path_filtered": report.path_filtered,
        "path_downgraded": report.path_downgraded,
        "by_rule": [row.to_dict() for row in summarize_rules(report)],
        "owasp_asi_score": posture.score if posture is not None else 100,
        "owasp_asi_grade": posture.grade if posture is not None else "A",
        "attack_chains": [ch.to_dict() for ch in chains],
        "findings": enriched_findings,
    }, indent=2) + "\n"


def build_artifacts(
    report: ScanReport,
    root: Path,
    inventory: InventoryReport | None,
    chains: list[AttackChain],
    posture: AsiPosture | None,
    *,
    bundle: bool,
    sarif: bool,
    html: bool,
) -> dict[str, str]:
    """Finish structural checks before writing any files from a scan."""
    output: dict[str, str] = {}
    errors: list[str] = []
    if bundle or sarif:
        sarif_doc = build_sarif_report(report, repo_root=root)
        errors.extend(validate_sarif_report(sarif_doc))
        output["report.sarif"] = sarif_to_json(sarif_doc)
    if bundle or html:
        output["report.html"] = render_html_report(
            report, inventory=inventory, chains=chains, posture=posture, repo_root=root,
        )
    if bundle:
        if report.truncated_count or report.errors or inventory is None or posture is None:
            raise ValueError("Cannot write a bundle from an incomplete report.")
        csv_text = build_codex_csv(report, repo_root=root)
        codex_doc = build_codex_findings_json(report, repo_root=root)
        bom = build_cyclonedx_aibom(inventory, repo_root=root)
        errors.extend(validate_codex_csv(csv_text))
        errors.extend(validate_codex_findings_json(codex_doc))
        errors.extend(validate_cyclonedx_aibom(bom))
        output["codex-findings.csv"] = csv_text
        output["codex-findings.json"] = json.dumps(codex_doc, indent=2) + "\n"
        output["ai-bom.md"] = format_inventory_markdown(inventory)
        output["aibom.cdx.json"] = json.dumps(bom, indent=2) + "\n"
        output["owasp-asi-scorecard.md"] = format_asi_markdown(posture) + "\n" + format_attack_chains_markdown(chains)
    if errors:
        raise ValueError("Invalid audit export. " + " ".join(errors[:5]))
    return output


def write_artifacts(
    artifacts: dict[str, str], *, bundle_out: str, sidecars: dict[str, tuple[str, str]],
    github_output: str, inputs: list[Path], baseline_input: Path | None,
) -> None:
    """Validate all destinations and finish writing temporary files before replacing reports."""
    if not (bundle_out or github_output or any(path for path, _ in sidecars.values())):
        return
    protected = set(inputs)
    if baseline_input:
        protected.add(baseline_input.resolve())
    targets: dict[Path, tuple[str, str]] = {}

    def register(path: Path, name: str, content: str) -> None:
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink > 1)):
            raise ValueError(f"Expected a regular, unlinked report file: {path.name}")
        dest = path.resolve()
        if dest in protected:
            raise ValueError(f"Report would overwrite an input: {path.name}")
        if dest in targets and targets[dest][0] != name:
            raise ValueError("Different report formats require distinct output paths.")
        targets[dest] = name, content

    if bundle_out:
        for name, content in artifacts.items():
            register(Path(bundle_out) / name, name, content)
    for name, (filename, content) in sidecars.items():
        if filename:
            register(Path(filename), name, content)
    if github_output:
        register(Path(github_output), "github-output", "")
    for dest in targets:
        if any(parent in targets for parent in dest.parents):
            raise ValueError("A report file cannot also be a report directory.")

    pending: dict[Path, Path] = {}
    try:
        for dest, (name, content) in targets.items():
            if name == "github-output":
                continue  # The caller appends job outputs to the runner's existing file.
            dest.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(dir=dest.parent, delete=False) as handle:
                pending[dest] = Path(handle.name)
                handle.write(content.encode("utf-8"))
        for dest, temp in pending.items():
            temp.replace(dest)
    finally:
        for temp in pending.values():
            temp.unlink(missing_ok=True)
