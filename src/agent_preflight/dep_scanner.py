"""Zero-dependency offline advisory scanner for Python requirements*.txt and pyproject.toml."""

from __future__ import annotations

import re
from pathlib import Path

from agent_preflight.models import Category, Finding, Severity
from agent_preflight.structured_data import parse_toml

_PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==|~=|>=|<=|>|<)?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
)
_REQ_SPLIT_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")

# Tuple schema: (cve_id, detail, ((min_incl, max_excl), ...), remediation, cwe_id)
AdvisorySpec = tuple[str, str, tuple[tuple[tuple[int, int, int], tuple[int, int, int]], ...], str, str]

PYTHON_MCP_ADVISORIES: dict[str, list[AdvisorySpec]] = {
    "mcp": [
        (
            "CVE-2026-115563",
            "CVSS 7.5 OAuth credential disclosure (1.30.0/2.2.0 also patch CVE-2026-116684/116685/116686; 1.29.1/2.1.0 patch CVE-2026-109527)",
            (((1, 9, 1), (1, 30, 0)), ((2, 0, 0), (2, 2, 0))),
            "Upgrade mcp to >=1.30.0 (1.x) or >=2.2.0 (2.x) and configure issuer= on OAuth providers.",
            "CWE-522",
        ),
    ],
    "awslabs-aws-api-mcp-server": [
        (
            "CVE-2026-125271",
            "AWS 2026-176 denyList/elicitList policy bypass",
            (((0, 2, 13), (1, 5, 1)),),
            "Upgrade awslabs.aws-api-mcp-server to >=1.5.1.",
            "CWE-863",
        ),
    ],
    "gmail-mcp-server": [
        (
            "CVE-2026-161558",
            "CVSS 8.7 path traversal in download_attachment",
            (((1, 1, 10), (1, 1, 12)),),
            "Upgrade past 1.1.11 (>=1.1.12) to sanitize attachment filenames.",
            "CWE-22",
        ),
    ],
    "fastmcp": [
        (
            "CVE-2026-32871",
            "Critical SSRF/path traversal in OpenAPIProvider",
            (((0, 0, 0), (3, 2, 0)),),
            "Upgrade fastmcp to >=3.2.0 (3.4.17 on 3.x line, 4.2.11+ on 4.x line).",
            "CWE-918",
        ),
        (
            "CVE-2026-156830",
            "Function metadata enabled authorization flaw",
            (((4, 0, 0), (4, 2, 8)),),
            "Upgrade fastmcp to >=4.2.8 (4.2.11+ recommended).",
            "CWE-269",
        ),
    ],
    "mcp-atlassian": [
        (
            "CVE-2026-27825",
            "CVSS 9.1 critical arbitrary file write/RCE (and CVE-2026-27826 SSRF)",
            (((0, 0, 0), (0, 17, 0)),),
            "Upgrade mcp-atlassian to >=0.17.0 (>=0.22.0 recommended).",
            "CWE-22",
        ),
    ],
    "model-context-shell": [
        (
            "CVE-2026-160183",
            "Unpatched allowlist bypass in free-shell MCP server",
            (((0, 0, 0), (9999, 0, 0)),),
            "Remove model-context-shell and replace with narrow, closed-parameter tools.",
            "CWE-78",
        ),
    ],
}


def normalize_pep503(raw_name: str) -> str:
    """Normalize a Python distribution name per PEP 503."""
    return re.sub(r"[-_.]+", "-", raw_name.strip()).lower()


def is_python_dep_target(abs_item: Path) -> bool:
    """Return True for pyproject.toml or requirements*.txt manifests."""
    low = abs_item.name.lower()
    return low == "pyproject.toml" or (low.startswith("requirements") and low.endswith(".txt"))


def _parse_ver(raw_ver: str) -> tuple[int, int, int]:
    parts = [int(seg) for seg in raw_ver.split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def check_python_mcp_advisories(raw_spec: str) -> list[tuple[str, str, str, str, str, bool]]:
    """Return list of (pkg_name, cve_id, detail, remediation, cwe_id, is_range) hits."""
    cleaned = raw_spec.split(";", 1)[0].strip()
    if not cleaned or cleaned.startswith(("#", "-")):
        return []
    hits: list[tuple[str, str, str, str, str, bool]] = []
    match = _PEP508_RE.match(cleaned)
    if match is None:
        return hits
    pkg_norm = normalize_pep503(match.group(1))
    adv_list = PYTHON_MCP_ADVISORIES.get(pkg_norm)
    if not adv_list:
        return hits
    op = match.group(2) or ""
    ver = _parse_ver(match.group(3))
    is_range = op in ("~=", ">=", ">", "")
    for cve_id, detail, ranges, remediation, cwe_id in adv_list:
        if op == "<" or op == "<=":
            continue
        if any(low <= ver < high for low, high in ranges):
            hits.append((pkg_norm, cve_id, detail, remediation, cwe_id, is_range))
    return hits


def _scan_spec_entries(entries: list[tuple[int, str]], file_label: str) -> list[Finding]:
    out: list[Finding] = []
    for line_no, raw_spec in entries:
        for pkg_norm, cve_id, detail, remediation, cwe_id, is_range in check_python_mcp_advisories(raw_spec):
            sev = Severity.WARNING if is_range else Severity.ERROR
            qual = "floor allows vulnerable build" if is_range else "pins vulnerable build"
            out.append(Finding(
                rule_id="APF306",
                severity=sev,
                category=Category.SECURITY,
                message=f"{cve_id} ({detail}): {pkg_norm} ({raw_spec.strip()[:60]}) {qual}.",
                file_path=file_label,
                line=max(1, line_no),
                snippet=raw_spec.strip()[:120],
                remediation=remediation,
                cwe_id=cwe_id,
                confidence="high",
                reachability="config",
            ))
    return out


def _line_of(raw_lines: list[str], needle: str, fallback: int = 1) -> int:
    for idx, line_txt in enumerate(raw_lines, start=1):
        if needle in line_txt:
            return idx
    return max(1, fallback)


def scan_python_mcp_dependencies(raw_src: str, file_label: str) -> list[Finding]:
    """Scan requirements*.txt or pyproject.toml for known vulnerable Python MCP packages."""
    low = Path(file_label).name.lower()
    raw_lines = raw_src.splitlines()
    entries: list[tuple[int, str]] = []
    if low == "pyproject.toml":
        doc = parse_toml(raw_src)
        proj = doc.data.get("project")
        if isinstance(proj, dict):
            deps = proj.get("dependencies")
            if isinstance(deps, list):
                for item in deps:
                    if isinstance(item, str):
                        entries.append((_line_of(raw_lines, item.split(";", 1)[0].strip(), 1), item))
            opt = proj.get("optional-dependencies")
            if isinstance(opt, dict):
                for group_list in opt.values():
                    if isinstance(group_list, list):
                        for item in group_list:
                            if isinstance(item, str):
                                entries.append((_line_of(raw_lines, item.split(";", 1)[0].strip(), 1), item))
        dep_groups = doc.data.get("dependency-groups")
        if isinstance(dep_groups, dict):
            for group_list in dep_groups.values():
                if isinstance(group_list, list):
                    for item in group_list:
                        if isinstance(item, str):
                            entries.append((_line_of(raw_lines, item.split(";", 1)[0].strip(), 1), item))
    else:
        for idx, line_txt in enumerate(raw_lines, start=1):
            stripped = line_txt.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            entries.append((idx, stripped))
    return _scan_spec_entries(entries, file_label)
