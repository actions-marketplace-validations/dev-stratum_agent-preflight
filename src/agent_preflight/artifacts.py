"""Build and validate complete offline audit files independently of stdout limits."""

from __future__ import annotations

import json
from pathlib import Path

from agent_preflight.attack_chains import AttackChain, format_attack_chains_markdown
from agent_preflight.cyclonedx import build_cyclonedx_aibom, validate_cyclonedx_aibom
from agent_preflight.html_report import render_html_report
from agent_preflight.inventory import InventoryReport, format_inventory_markdown
from agent_preflight.models import ScanReport
from agent_preflight.owasp_asi import AsiPosture, format_asi_markdown
from agent_preflight.sarif import (
    build_codex_csv,
    build_codex_findings_json,
    build_sarif_report,
    sarif_to_json,
    validate_codex_csv,
    validate_codex_findings_json,
    validate_sarif_report,
)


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
    artifacts: dict[str, str], *, bundle_out: str, sarif_out: str, html_out: str,
) -> None:
    """Reject ambiguous output paths before replacing any previous reports."""
    targets: dict[Path, str] = {}
    if bundle_out:
        targets.update({(Path(bundle_out) / name).absolute(): name for name in artifacts})
    for path, name in ((sarif_out, "report.sarif"), (html_out, "report.html")):
        if path:
            target = Path(path).absolute()
            if target in targets and targets[target] != name:
                raise ValueError("Different report formats require distinct output paths.")
            targets[target] = name
    for dest in targets:
        if dest.is_symlink() or (dest.exists() and not dest.is_file()):
            raise ValueError(f"Expected a regular report file: {dest.name}")
    if bundle_out:
        Path(bundle_out).mkdir(parents=True, exist_ok=True)
    for dest, name in targets.items():
        dest.write_text(artifacts[name], encoding="utf-8", newline="\n")
