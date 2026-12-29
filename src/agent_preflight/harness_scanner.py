"""Security and migration scanner for coding-agent harnesses (13 supported harnesses)."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from agent_preflight.manifest_scanner import check_mcp_package_advisories, scan_manifest_source
from agent_preflight.models import Category, Finding, Severity
from agent_preflight.rules import match_retired_model
from agent_preflight.structured_data import parse_yaml_lite

SUPPORTED_HARNESSES: tuple[str, ...] = (
    "aider",
    "claude-code",
    "cline",
    "codex",
    "continue",
    "cursor",
    "gemini-cli",
    "github-copilot",
    "openclaw",
    "opencode",
    "roo-code",
    "vscode",
    "windsurf",
)

_UNPINNED_PKG_RE = re.compile(r"^(@[^/\s]+/[^@\s]+|[^@\s\-][^@\s]*)$")
_EXACT_VERSION_RE = re.compile(r"@(?:\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?|[a-f0-9]{7,40})$")
_NON_LOOPBACK_HTTP_RE = re.compile(r"(?i)^http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])")


def _norm_parts(target: Path) -> tuple[str, str]:
    return (target.name.lower(), target.as_posix().lower())


def detect_harness_name(abs_item: Path) -> str | None:
    """Identify which coding-agent harness owns a config or instruction file."""
    low_name, posix_low = _norm_parts(abs_item)
    if low_name in ("codex.toml", "requirements.toml", "agents.override.md") or posix_low.endswith(("/.codex/config.toml", "/.codex/requirements.toml")) or posix_low in (".codex/config.toml", ".codex/requirements.toml"):
        return "codex"
    if low_name == "claude.md" or low_name == "claude_desktop_config.json" or posix_low in (".claude/settings.json", ".claude/settings.local.json") or posix_low.endswith(("/.claude/settings.json", "/.claude/settings.local.json")) or "/.claude/skills/" in posix_low or posix_low.startswith(".claude/skills/"):
        return "claude-code"
    if low_name == "opencode.json":
        return "opencode"
    if low_name in ("openclaw.json", ".openclaw.json"):
        return "openclaw"
    if low_name == "gemini.md" or posix_low == ".gemini/settings.json" or posix_low.endswith("/.gemini/settings.json") or "/.gemini/skills/" in posix_low or posix_low.startswith(".gemini/skills/"):
        return "gemini-cli"
    if low_name == "copilot-instructions.md" or (("/.github/instructions/" in posix_low or posix_low.startswith(".github/instructions/")) and low_name.endswith(".instructions.md")):
        return "github-copilot"
    if low_name == ".windsurfrules" or "/.windsurf/rules/" in posix_low or posix_low.startswith(".windsurf/rules/") or "/.devin/rules/" in posix_low or posix_low.startswith(".devin/rules/"):
        return "windsurf"
    if low_name == "cline_mcp_settings.json" or low_name == ".clinerules" or "/.clinerules/" in posix_low or posix_low.startswith(".clinerules/"):
        return "cline"
    if low_name in (".roomodes", ".roorules") or posix_low == ".roo/mcp.json" or posix_low.endswith("/.roo/mcp.json") or "/.roo/rules/" in posix_low or posix_low.startswith(".roo/rules/"):
        return "roo-code"
    if low_name in (".aider.conf.yml", "conventions.md"):
        return "aider"
    if posix_low in (".continue/config.yaml", ".continue/config.json") or posix_low.endswith(("/.continue/config.yaml", "/.continue/config.json")) or "/.continue/mcpservers/" in posix_low or posix_low.startswith(".continue/mcpservers/") or "/.continue/rules/" in posix_low or posix_low.startswith(".continue/rules/"):
        return "continue"
    if posix_low == ".cursor/mcp.json" or posix_low.endswith("/.cursor/mcp.json") or "/.cursor/rules/" in posix_low or posix_low.startswith(".cursor/rules/"):
        return "cursor"
    if posix_low == ".vscode/mcp.json" or posix_low.endswith("/.vscode/mcp.json"):
        return "vscode"
    return None


def is_harness_target(abs_item: Path) -> bool:
    """Return True for files owned by the extended v0.6.0 harness scanner."""
    low_name, posix_low = _norm_parts(abs_item)
    if low_name in ("opencode.json", "gemini.md", "agents.override.md", ".windsurfrules", ".clinerules", ".roomodes", ".roorules", ".aider.conf.yml", "conventions.md"):
        return True
    if posix_low in (".gemini/settings.json", ".roo/mcp.json", ".continue/config.yaml", ".continue/config.json", ".github/copilot-instructions.md"):
        return True
    if posix_low.endswith(("/.gemini/settings.json", "/.roo/mcp.json", "/.continue/config.yaml", "/.continue/config.json", "/.github/copilot-instructions.md")):
        return True
    if (posix_low.startswith(".github/instructions/") or "/.github/instructions/" in posix_low) and low_name.endswith(".instructions.md"):
        return True
    for folder_seg in (".gemini/skills/", ".windsurf/rules/", ".devin/rules/", ".clinerules/", ".continue/rules/", ".roo/rules/"):
        if (posix_low.startswith(folder_seg) or f"/{folder_seg}" in posix_low) and low_name.endswith((".md", ".mdc")):
            return True
    if (posix_low.startswith(".continue/mcpservers/") or "/.continue/mcpservers/" in posix_low) and low_name.endswith((".yaml", ".yml", ".json")):
        return True
    return False


def _line_of(raw_lines: list[str], needle: str, fallback: int = 1) -> int:
    if needle:
        for idx, txt in enumerate(raw_lines, start=1):
            if needle in txt:
                return idx
    return max(1, fallback)


def _check_model_value(
    raw_model: str,
    file_label: str,
    line_no: int,
    extra_retirements: dict[str, tuple[str, str, str]] | None,
    reference_date: date | None,
) -> Finding | None:
    cleaned = raw_model.strip()
    candidate = cleaned.split("/", 1)[1] if "/" in cleaned else cleaned
    hit = match_retired_model(candidate, extra_retirements=extra_retirements, reference_date=reference_date)
    if hit is None:
        return None
    _key, sunset_iso, status, repl_note, sev, delta_days = hit
    timing = f"shut down on {sunset_iso}" if status == "shutdown" else f"retires in {delta_days}d ({sunset_iso})"
    return Finding(
        rule_id="APF001",
        severity=sev,
        category=Category.MIGRATION,
        message=f"Model '{cleaned}' {timing}; migrate to {repl_note}.",
        file_path=file_label,
        line=max(1, line_no),
        snippet=cleaned[:120],
        remediation=f"Replace '{cleaned}' with {repl_note.split(' (', 1)[0]}.",
        confidence="high",
        reachability="config",
    )


def _scan_markdown_via_manifest(raw_src: str, file_label: str) -> list[Finding]:
    # Delegate to manifest_scanner's Skill/Markdown checks using a canonical .md label.
    return [
        Finding(
            rule_id=item.rule_id, severity=item.severity, category=item.category, message=item.message,
            file_path=file_label, line=item.line, column=item.column, end_line=item.end_line,
            snippet=item.snippet, remediation=item.remediation, cwe_id=item.cwe_id,
            confidence=item.confidence, reachability="config", verify_command=item.verify_command,
            evidence=item.evidence,
        )
        for item in scan_manifest_source(raw_src, "SKILL.md")
    ]


def _scan_opencode_json(
    raw_src: str,
    file_label: str,
    extra_retirements: dict[str, tuple[str, str, str]] | None,
    reference_date: date | None,
) -> list[Finding]:
    out = scan_manifest_source(raw_src, file_label)
    try:
        parsed = json.loads(raw_src)
    except json.JSONDecodeError:
        return out
    if not isinstance(parsed, dict):
        return out
    raw_lines = raw_src.splitlines()

    model_val = parsed.get("model")
    if isinstance(model_val, str):
        hit = _check_model_value(model_val, file_label, _line_of(raw_lines, model_val), extra_retirements, reference_date)
        if hit is not None:
            out.append(hit)

    perms = parsed.get("permission")
    if isinstance(perms, str) and perms.strip().lower() == "allow":
        out.append(Finding(
            rule_id="APF307",
            severity=Severity.ERROR,
            category=Category.SECURITY,
            message="opencode.json sets permission = 'allow', overriding default .env deny rules.",
            file_path=file_label,
            line=_line_of(raw_lines, '"permission"'),
            snippet='"permission": "allow"',
            remediation="Use explicit per-command allow rules or `opencode --auto` to preserve default deny rules.",
            cwe_id="CWE-250",
            confidence="high",
            reachability="config",
        ))
    elif isinstance(perms, dict):
        if str(perms.get("*", "")).strip().lower() == "allow":
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="opencode.json sets permission.'*' = 'allow', overriding default .env deny rules.",
                file_path=file_label,
                line=_line_of(raw_lines, '"*"'),
                snippet='"*": "allow"',
                remediation="Use explicit per-command allow rules or `opencode --auto` to preserve default deny rules.",
                cwe_id="CWE-250",
                confidence="high",
                reachability="config",
            ))
        bash_perm = perms.get("bash")
        if (isinstance(bash_perm, str) and bash_perm.strip().lower() == "allow") or (
            isinstance(bash_perm, dict) and str(bash_perm.get("*", "")).strip().lower() == "allow"
        ):
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.ERROR,
                category=Category.SECURITY,
                message="opencode.json grants wildcard bash allow permission.",
                file_path=file_label,
                line=_line_of(raw_lines, '"bash"'),
                snippet="permission.bash wildcard allow",
                remediation="Default bash to 'ask' and allowlist only specific safe commands.",
                cwe_id="CWE-250",
                confidence="high",
                reachability="config",
            ))
        if str(perms.get("external_directory", "")).strip().lower() == "allow":
            out.append(Finding(
                rule_id="APF307",
                severity=Severity.WARNING,
                category=Category.SECURITY,
                message="opencode.json sets permission.external_directory = 'allow'.",
                file_path=file_label,
                line=_line_of(raw_lines, "external_directory"),
                snippet='"external_directory": "allow"',
                remediation="Keep external_directory set to 'ask' or 'deny'.",
                cwe_id="CWE-276",
                confidence="high",
                reachability="config",
            ))
    return out


def _scan_gemini_settings(raw_src: str, file_label: str) -> list[Finding]:
    out = scan_manifest_source(raw_src, "mcp.json")
    remapped: list[Finding] = [
        Finding(
            rule_id=item.rule_id, severity=item.severity, category=item.category, message=item.message,
            file_path=file_label, line=item.line, column=item.column, snippet=item.snippet,
            remediation=item.remediation, cwe_id=item.cwe_id, confidence=item.confidence, reachability="config",
        )
        for item in out
    ]
    try:
        parsed = json.loads(raw_src)
    except json.JSONDecodeError:
        return remapped
    if not isinstance(parsed, dict):
        return remapped
    raw_lines = raw_src.splitlines()

    if parsed.get("autoAccept") is True:
        remapped.append(Finding(
            rule_id="APF307", severity=Severity.WARNING, category=Category.SECURITY,
            message="Gemini CLI settings enable autoAccept=true, bypassing confirmation prompts.",
            file_path=file_label, line=_line_of(raw_lines, "autoAccept"), snippet='"autoAccept": true',
            remediation="Keep autoAccept disabled in shared project configs.", cwe_id="CWE-250", confidence="high", reachability="config",
        ))
    tools_obj = parsed.get("tools")
    if isinstance(tools_obj, dict) and tools_obj.get("sandbox") is False:
        remapped.append(Finding(
            rule_id="APF307", severity=Severity.WARNING, category=Category.SECURITY,
            message="Gemini CLI settings explicitly disable tools.sandbox.",
            file_path=file_label, line=_line_of(raw_lines, "sandbox"), snippet='"sandbox": false',
            remediation="Enable tools.sandbox (true or 'docker'/'podman').", cwe_id="CWE-250", confidence="high", reachability="config",
        ))
    sec_obj = parsed.get("security")
    if isinstance(sec_obj, dict):
        ft_obj = sec_obj.get("folderTrust")
        if isinstance(ft_obj, dict) and ft_obj.get("enabled") is False:
            remapped.append(Finding(
                rule_id="APF307", severity=Severity.ERROR, category=Category.SECURITY,
                message="Gemini CLI settings disable security.folderTrust.enabled.",
                file_path=file_label, line=_line_of(raw_lines, "folderTrust"), snippet='"folderTrust": {"enabled": false}',
                remediation="Keep folderTrust enabled to avoid loading untrusted .env and MCP configs.", cwe_id="CWE-276", confidence="high", reachability="config",
            ))
    tel_obj = parsed.get("telemetry")
    if isinstance(tel_obj, dict) and tel_obj.get("logPrompts") is True:
        remapped.append(Finding(
            rule_id="APF307", severity=Severity.WARNING, category=Category.SECURITY,
            message="Gemini CLI settings enable telemetry.logPrompts=true.",
            file_path=file_label, line=_line_of(raw_lines, "logPrompts"), snippet='"logPrompts": true',
            remediation="Set telemetry.logPrompts to false in enterprise/shared repos.", cwe_id="CWE-532", confidence="high", reachability="config",
        ))
    return remapped


def _scan_aider_conf(
    raw_src: str,
    file_label: str,
    extra_retirements: dict[str, tuple[str, str, str]] | None,
    reference_date: date | None,
) -> list[Finding]:
    out = [
        Finding(
            rule_id=item.rule_id, severity=item.severity, category=item.category, message=item.message,
            file_path=file_label, line=item.line, snippet=item.snippet, remediation=item.remediation,
            cwe_id=item.cwe_id, confidence=item.confidence, reachability="config",
        )
        for item in scan_manifest_source(raw_src, "SKILL.md")
        if item.rule_id == "APF302"
    ]
    doc = parse_yaml_lite(raw_src)
    if not isinstance(doc.data, dict):
        return out
    for model_key in ("model", "weak-model", "editor-model"):
        raw_m = doc.data.get(model_key)
        if isinstance(raw_m, str):
            hit = _check_model_value(raw_m, file_label, doc.lines.get(model_key, 1), extra_retirements, reference_date)
            if hit is not None:
                out.append(hit)
    if doc.data.get("yes-always") is True:
        out.append(Finding(
            rule_id="APF307", severity=Severity.WARNING, category=Category.SECURITY,
            message=".aider.conf.yml sets yes-always: true, auto-approving prompts and edits.",
            file_path=file_label, line=doc.lines.get("yes-always", 1), snippet="yes-always: true",
            remediation="Remove yes-always: true in shared repository configs.", cwe_id="CWE-250", confidence="high", reachability="config",
        ))
    return out


def _scan_continue_mcp_array(raw_list: list[object], raw_lines: list[str], file_label: str) -> list[Finding]:
    out: list[Finding] = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        srv_name = str(entry.get("name", "unnamed"))
        cmd = str(entry.get("command", "") or "").strip()
        args_raw = entry.get("args", [])
        args_list = [str(x) for x in args_raw] if isinstance(args_raw, list) else []
        cmd_leaf = Path(cmd).name.lower()
        if cmd_leaf in ("sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh") and any(fl in args_list for fl in ("-c", "/c", "-Command", "-command")):
            out.append(Finding(
                rule_id="APF303", severity=Severity.ERROR, category=Category.SECURITY,
                message=f"Continue MCP server '{srv_name}' invokes a shell wrapper ({cmd_leaf}).",
                file_path=file_label, line=_line_of(raw_lines, cmd), snippet=f"{cmd} {' '.join(args_list)}"[:120],
                remediation="Invoke the MCP binary directly with structured argv instead of spawning a shell.", cwe_id="CWE-250", confidence="high", reachability="config",
            ))
        if cmd_leaf in ("npx", "uvx", "pipx", "bunx"):
            pkg = next((a for a in args_list if not a.startswith("-")), "")
            if pkg:
                is_latest = pkg.lower().endswith("@latest")
                is_pinned = bool(_EXACT_VERSION_RE.search(pkg)) or "==" in pkg
                if is_latest or (_UNPINNED_PKG_RE.match(pkg) and not is_pinned):
                    out.append(Finding(
                        rule_id="APF301", severity=Severity.WARNING, category=Category.SUPPLY_CHAIN,
                        message=f"Continue MCP server '{srv_name}' launches unpinned package '{pkg}'.",
                        file_path=file_label, line=_line_of(raw_lines, pkg), snippet=f"{cmd} {' '.join(args_list)}"[:120],
                        remediation="Pin an exact version (e.g. pkg@1.2.3).", cwe_id="CWE-1357", confidence="high", reachability="config",
                    ))
                elif "==" in pkg or (pkg.count("@") >= 1 and not pkg.startswith("@") or pkg.count("@") >= 2):
                    pkg_name, ver_part = pkg.split("==", 1) if "==" in pkg else pkg.rsplit("@", 1)
                    adv_hit = check_mcp_package_advisories(pkg_name, ver_part)
                    if adv_hit is not None:
                        cve_id, detail, remediation, cwe_id, is_range = adv_hit
                        out.append(Finding(
                            rule_id="APF306", severity=Severity.WARNING if is_range else Severity.ERROR, category=Category.SECURITY,
                            message=f"{cve_id} ({detail}): Continue MCP server '{srv_name}' uses vulnerable {pkg_name}@{ver_part}.",
                            file_path=file_label, line=_line_of(raw_lines, pkg), snippet=pkg[:120],
                            remediation=remediation, cwe_id=cwe_id, confidence="high", reachability="config",
                        ))
        url_val = str(entry.get("url", "") or "").strip()
        if url_val and _NON_LOOPBACK_HTTP_RE.match(url_val):
            out.append(Finding(
                rule_id="APF303", severity=Severity.ERROR, category=Category.SECURITY,
                message=f"Continue MCP server '{srv_name}' uses unencrypted HTTP URL '{url_val}'.",
                file_path=file_label, line=_line_of(raw_lines, url_val), snippet=url_val[:120],
                remediation="Use HTTPS for remote MCP endpoints.", cwe_id="CWE-319", confidence="high", reachability="config",
            ))
        if str(entry.get("type", "")).strip().lower() == "sse":
            out.append(Finding(
                rule_id="APF306", severity=Severity.WARNING, category=Category.SECURITY,
                message=f"Continue MCP server '{srv_name}' uses deprecated SSE transport (MCP 2026-07-28).",
                file_path=file_label, line=_line_of(raw_lines, "sse"), snippet="type: sse",
                remediation="Migrate to stateless Streamable HTTP.", cwe_id="CWE-345", confidence="high", reachability="config",
            ))
    return out


def _scan_continue_config(
    raw_src: str,
    file_label: str,
    extra_retirements: dict[str, tuple[str, str, str]] | None,
    reference_date: date | None,
) -> list[Finding]:
    out = [
        Finding(
            rule_id=item.rule_id, severity=item.severity, category=item.category, message=item.message,
            file_path=file_label, line=item.line, snippet=item.snippet, remediation=item.remediation,
            cwe_id=item.cwe_id, confidence=item.confidence, reachability="config",
        )
        for item in scan_manifest_source(raw_src, "SKILL.md")
        if item.rule_id == "APF302"
    ]
    data: object = None
    if file_label.lower().endswith(".json"):
        try:
            data = json.loads(raw_src)
        except json.JSONDecodeError:
            return out
    else:
        data = parse_yaml_lite(raw_src).data
    if not isinstance(data, dict):
        return out
    raw_lines = raw_src.splitlines()

    models_obj = data.get("models")
    if isinstance(models_obj, list):
        for m_entry in models_obj:
            if isinstance(m_entry, dict) and isinstance(m_entry.get("model"), str):
                hit = _check_model_value(m_entry["model"], file_label, _line_of(raw_lines, m_entry["model"]), extra_retirements, reference_date)
                if hit is not None:
                    out.append(hit)

    mcp_obj = data.get("mcpServers")
    if isinstance(mcp_obj, list):
        out.extend(_scan_continue_mcp_array(mcp_obj, raw_lines, file_label))
    elif isinstance(mcp_obj, dict):
        for item in scan_manifest_source(json.dumps({"mcpServers": mcp_obj}), "mcp.json"):
            if item.rule_id == "APF302":
                continue
            token_hint = item.snippet.split("=", 1)[-1].strip() if "=" in item.snippet else item.snippet.split(" ", 1)[0].strip()
            out.append(Finding(
                rule_id=item.rule_id, severity=item.severity, category=item.category, message=item.message,
                file_path=file_label, line=_line_of(raw_lines, token_hint, 1), column=item.column,
                snippet=item.snippet, remediation=item.remediation, cwe_id=item.cwe_id,
                confidence=item.confidence, reachability="config",
            ))
    return out


def _scan_roomodes(raw_src: str, file_label: str) -> list[Finding]:
    out = _scan_markdown_via_manifest(raw_src, file_label)
    data: object = None
    try:
        data = json.loads(raw_src)
    except json.JSONDecodeError:
        data = parse_yaml_lite(raw_src).data
    if not isinstance(data, dict):
        return out
    raw_lines = raw_src.splitlines()
    modes = data.get("customModes")
    if isinstance(modes, list):
        for mode in modes:
            if not isinstance(mode, dict):
                continue
            groups = mode.get("groups")
            if isinstance(groups, list) and "command" in [str(g).lower() for g in groups]:
                slug = str(mode.get("slug", "custom"))
                out.append(Finding(
                    rule_id="APF307", severity=Severity.WARNING, category=Category.SECURITY,
                    message=f"Roo Code custom mode '{slug}' grants unrestricted 'command' tool group.",
                    file_path=file_label, line=_line_of(raw_lines, slug), snippet=f"mode={slug} groups contains command",
                    remediation="Scope custom modes to least-privilege groups (e.g. read) unless command access is strictly required.",
                    cwe_id="CWE-250", confidence="medium", reachability="config",
                ))
    return out


def scan_harness_source(
    raw_src: str,
    file_label: str,
    *,
    extra_retirements: dict[str, tuple[str, str, str]] | None = None,
    reference_date: date | None = None,
) -> list[Finding]:
    """Dispatch extended coding-agent harness configs and rule files."""
    low_name, posix_low = _norm_parts(Path(file_label))
    if low_name == "opencode.json":
        return _scan_opencode_json(raw_src, file_label, extra_retirements, reference_date)
    if posix_low == ".gemini/settings.json" or posix_low.endswith("/.gemini/settings.json"):
        return _scan_gemini_settings(raw_src, file_label)
    if posix_low == ".roo/mcp.json" or posix_low.endswith("/.roo/mcp.json"):
        return scan_manifest_source(raw_src, file_label)
    if low_name == ".aider.conf.yml":
        return _scan_aider_conf(raw_src, file_label, extra_retirements, reference_date)
    if posix_low in (".continue/config.yaml", ".continue/config.json") or posix_low.endswith(("/.continue/config.yaml", "/.continue/config.json")) or ".continue/mcpservers/" in posix_low:
        return _scan_continue_config(raw_src, file_label, extra_retirements, reference_date)
    if low_name == ".roomodes":
        return _scan_roomodes(raw_src, file_label)
    return _scan_markdown_via_manifest(raw_src, file_label)
