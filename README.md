# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![mypy --strict](https://img.shields.io/badge/mypy-strict-informational)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Review OpenAI and Anthropic model migrations, MCP settings and coding agent changes offline.

Find which files use a retiring model, check a staged change or compare two scans in CI. The Python 3.10+ CLI uses only the standard library. It reads source and configuration without starting agents, calling a model or sending telemetry.

[Quickstart](#quickstart) · [Compare two scans](#compare-two-scans) · [Plan migrations](#plan-and-preview-migrations) · [GitHub Action](#pull-request-example) · [Release notes](https://github.com/dev-stratum/agent-preflight/releases/tag/v0.7.1)

## At a Glance

| Task | Command |
| --- | --- |
| Check the installation and bundled export formats | `agent-preflight doctor` |
| Print a summary and save the full scan | `agent-preflight --format summary --json-out scan.json .` |
| Check the staged Git snapshot | `agent-preflight --staged .` |
| Review production model and endpoint deadlines | `agent-preflight inventory --production-only --fail-within 30 .` |
| Review OWASP ASI01–ASI10 and related findings | `agent-preflight posture --format markdown .` |
| Check reviewed agent files for drift | `agent-preflight verify-lock .` |
| Write seven local reports without failing on findings | `agent-preflight --bundle-out audit-bundle --fail-on none .` |

## Quickstart

Use a checkout of [v0.7.1](https://github.com/dev-stratum/agent-preflight/releases/tag/v0.7.1). From its root you can run the CLI without installing anything.

```bash
PYTHONPATH=src python -m agent_preflight doctor
PYTHONPATH=src python -m agent_preflight --format summary .
```

In PowerShell, set `$env:PYTHONPATH = "src"` and use `python -m agent_preflight`. For a reusable `agent-preflight` command, install from the checkout in an environment with setuptools 77 or newer available locally.

```bash
python -m pip install --no-index --no-build-isolation --no-deps .
```

Run the following commands from the project you want to review. Every CLI example also works with `python -m agent_preflight` in place of `agent-preflight`.

## Review a change

```bash
agent-preflight --diff origin/main --format markdown-pr --max-findings 10 .
agent-preflight --staged --format json .
agent-preflight --format summary --only-rules APF001,APF004 .
```

- `--diff REF` compares tracked files in the working tree with a locally available revision. `--staged` reads blobs from the Git index, including files with further unstaged edits. Both keep unchanged imports in the selected paths as context and report changes on matching lines. Use `.` to include the whole project as context. The project policy and ignore files come from the working tree.
- `--max-findings N` limits detail rows on stdout. Errors come first, with one example per rule at each severity before repeats. The gate, score, rule totals, Action outputs and sidecar files use the full result. The PR table shows at most 25 rows. JSON reports include `total_count`, `emitted_count`, `truncated_count` and `by_rule`.
- Exit `0` means the chosen check passed. Exit `1` means a policy threshold, report regression or drift check failed. Exit `2` indicates a command, input or export error. For scans, `--fail-on` accepts `error` (default), `warning`, `note` and `none`. Input errors still fail with `none`.

### Compare two scans

Use the same inputs and policy date to compare a migration before and after editing your code. Both scans save all findings even if you limit the console output.

```bash
agent-preflight --reference-date 2026-12-30 --format summary --json-out before.json --fail-on none src
# Make the migration and run your application tests.
agent-preflight --reference-date 2026-12-30 --format summary --json-out after.json --fail-on none src
agent-preflight diff-reports before.json after.json --fail-on warning
```

The comparison lists new, escalated and resolved findings and counts those that persist. Here a new warning or error fails the check, as does an escalation to either severity. An unchanged error stays visible in the persistent count and does not fail this comparison. Omit `--fail-on` to include notes in the gate, or use `none` to report only.

Use native scan JSON. `diff-reports` checks totals and rejects truncated reports and mixed scan modes (`full`, `diff`, `staged`). Older reports without a mode are treated as full scans. Matching modes alone cannot tell whether you selected the same paths, rules, baseline or Git base. For a project-wide comparison use two full scans.

### Acknowledge existing findings

```bash
agent-preflight --write-baseline reviewed.json --fail-on none .
agent-preflight --baseline reviewed.json --format summary .
```

Review the full scan before adopting a baseline. Schema 2.0 stores hashes, severity and occurrence counts. A second identical finding or a higher severity surfaces again. Older `fingerprints` lists remain readable, with one acknowledgement per entry and no original severity information. Regenerate from a reviewed scan to track escalations.

### Configure noise controls

The CLI discovers `.preflight.json` from the working directory up to the Git root. `--no-config` bypasses this file. Directory scans also honor simple ordered patterns in the root `.gitignore` and `.preflightignore`, including directory patterns and `!` overrides. Explicit files bypass ignore patterns. Configured and CLI exclusions are path fragments.

```json
{
  "fail_on": "warning",
  "exclude": ["generated/clients"],
  "disable": [],
  "custom_retirements": {
    "team-model": {
      "sunset": "2027-01-03",
      "replacement": "team-next",
      "note": "Move the review service first."
    }
  }
}
```

In recognized test, example, mock, bench and fixture paths, the default scan filters `APF102`–`APF104`, `APF203`, `APF305` and non-CVE `APF306` results. `APF302` becomes a note. CVE matches keep their severity. JSON exposes counts under `path_filtered` and `path_downgraded`. Use `--strict-paths` for the production policy everywhere.

Python and supported C-style languages accept suppressions in real line comments. An inline directive covers its own line. A standalone directive covers the next line. For example, `# preflight: ignore[APF001] owner=@platform expires=2027-01-14` remains valid through that date. An expired match returns as an error even with a baseline. Use `//` in TypeScript, Go or Rust.

## Plan and preview migrations

```bash
agent-preflight inventory --reference-date 2026-12-29 --fail-within 5 .
agent-preflight inventory --production-only --format cyclonedx .
agent-preflight --fix-dry-run src
agent-preflight --fix-dry-run --allow-model-migrations src
```

For a project using `team-model` with the policy above, January 3 is five days away on December 29. A five-day gate fails and a four-day gate passes. The window includes deadlines on its final day and all overdue items. Python inventory follows local string assignments into model arguments and dictionaries within a straight-line block. It stops at ambiguous assignments or changes of scope. Without `--fail-within`, inventory is informational. `--production-only` removes recognized non-production files from inventory. The default includes them.

Scan, posture and inventory share `--reference-date YYYY-MM-DD`, defaulting to the UTC day. CycloneDX records that date in `metadata.properties` as `agent-preflight:reference_date`. Inventory groups model and endpoint locations, lists MCP launchers and records agent instruction files. It reads supported Codex profiles, Claude settings, OpenCode, Aider and Continue configurations.

Review the unified diff before using `--fix` on a clean working tree. Codemods operate on selected files and support specific Python, JavaScript/TypeScript and Go patterns. For example, a direct Responses request can migrate `max_tokens` to `max_output_tokens` without touching nearby Chat requests. Model replacements require `--allow-model-migrations`. Check behavior and rerun application tests after applying edits.

## What It Checks (25 Rules)

| Rules | Review focus |
| --- | --- |
| `APF001`–`APF004` | OpenAI and Anthropic model and endpoint retirements, fine-tuned base models, tool support, reasoning options and request parameters |
| `APF005`–`APF009` | History mutation, prompt caching, context budgets, agent execution bounds and Anthropic API changes |
| `APF101`–`APF104` | Missing timeouts, discarded errors, placeholder implementations, unbounded loops and Rust panic sites |
| `APF201`–`APF204` | Data flow into commands, evaluation or SQL, file paths and outbound requests |
| `APF301`–`APF304` | MCP launcher pins, credentials, server exposure and GitHub Actions workflows |
| `APF305`–`APF308` | Agent instructions, MCP protocol and dependency policies, harness settings, scripts and Dockerfiles |

The [rule catalog](src/agent_preflight/rules.py) gives each ID a severity, confidence and description. Coverage varies by language. Python uses the AST. JavaScript, TypeScript/TSX, Go and Rust use a shared lexer. Additional checks cover shell, Dockerfiles, Java and C#. Dependency checks use bundled Python and npm MCP advisory tables for supported `requirements*.txt`, `pyproject.toml` and `package.json` declarations.

The 13 harnesses are Aider, Claude Code, Cline, Codex, Continue, Cursor, Gemini CLI, GitHub Copilot, OpenClaw, OpenCode, Roo Code, VS Code and Windsurf.

## Verify agent files and captured MCP metadata

```bash
agent-preflight lock .
agent-preflight verify-lock .
agent-preflight --verify-deny-diff origin/main .
agent-preflight audit-mcp --format markdown turn1.json turn2.json
```

Run `lock` after reviewing your configuration. Commit `.agent-preflight.lock.json` and use `verify-lock` with the same scope in CI. The lock covers recognized settings, workflows, instructions and supported skill assets. It normalizes CRLF to LF before hashing. Verification lists added, removed and modified files. Review changes to both the files and the lock itself. The deny comparison also covers deletion of a Claude settings file.

Supply one complete, previously captured tool list per turn to `audit-mcp`. It accepts an array, `{"tools": [...]}` or a JSON-RPC `result.tools` object. Combine pages first. The first turn sets the reference for additions, removals and changes to descriptions or input schemas. The command never connects to an MCP server.

## Reports and GitHub Actions

```bash
agent-preflight --format github --sarif-out report.sarif --html-out report.html .
agent-preflight --format codex-json --verify-codex-schema --fail-on none .
agent-preflight --format codex-csv --verify-codex-schema --fail-on none .
agent-preflight posture --format markdown --fail-below 80 .
```

`--bundle-out audit-bundle` writes `report.html`, `report.sarif`, `codex-findings.csv`, `codex-findings.json`, `ai-bom.md`, `aibom.cdx.json` and `owasp-asi-scorecard.md`. The HTML report needs no scripts or external resources.

The offline export checks cover SARIF 2.1.0, CycloneDX 1.6 and the Codex Security 13-column CSV and v1.0 JSON formats. The repository uses `openai/codex-security` 0.15.0 as a compatibility reference. Run external tools such as `cs dependency alerts` separately. The CLI only writes local files. Review reports before sharing them. Paths, code excerpts, tool names and endpoint origins may identify your project.

### Pull request example

Use the [Agent Preflight Security Gate](https://github.com/marketplace/actions/agent-preflight-security-gate) with a locally available base ref. This example assumes pull requests targeting `main`.

```yaml
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: dev-stratum/agent-preflight@v0.7.1
    id: preflight
    with:
      paths: "."
      diff-ref: "origin/main"
      format: "github"
      max-findings: "10"
      json-out: "scan.json"
      sarif-out: "report.sarif"
      fail-on: "error"
```

In this example `scan.json` and `report.sarif` contain every finding in the selected diff. The files stay on the runner unless your workflow saves them. The scan outputs include `findings-count`, `error-count`, `warning-count`, `note-count`, `suppressed-count`, `files-scanned`, `owasp-asi-score` and `owasp-asi-grade`. Use `command: inventory` with `production-only` and `fail-within` for migration deadlines. See [action.yml](action.yml) for inputs and defaults.

### Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.7.1
    hooks:
      - id: agent-preflight-staged
```

The `agent-preflight` hook remains available for filename-based checks.

## Runtime SDKs

[Python](src/agent_preflight/stream_gate.py), [TypeScript, Go and Rust](sdks/README.md) provide `StreamToolCallGate` and `McpToolFirewall`. Buffer calls until completion, check arguments against the application schema, pin reviewed tool definitions and inspect each invocation before dispatch. The [SDK guide](sdks/README.md) describes each adapter's input and validation boundaries. See also the [reference integrations](integrations/).

## Verification & Benchmarks

Run `pytest -v`, `mypy --strict src` and `python benchmarks/evaluate.py --strict`. The [benchmark](benchmarks/evaluate.py) scores 66 expected file/rule pairs across 22 positive and 22 clean fixtures, with additional checks for Python and TypeScript cross-file evidence. This measures the checked-in corpus only. See [CONTRIBUTING.md](CONTRIBUTING.md) for the CI checks and [CHANGELOG.md](CHANGELOG.md) for upgrade notes.

## Limitations & Non-Goals

- Static analysis approximates imports, control flow and values. Dynamic configuration and unsupported syntax can be missed. The TOML and YAML readers implement subsets of those formats.
- Retirement dates, replacements and dependency advisories are versioned snapshots. Check current provider guidance and your resolved dependencies before acting. Custom retirement policy can override built-in dates.
- The OWASP score is a project-specific prioritization measure. Correlated findings may belong to unrelated execution paths. Verify reachability before acting on a chain.
- Export validation checks documented structural invariants offline. It cannot confirm acceptance by a remote importer.
- Runtime guards run in-process. Applications remain responsible for authorization, schema validation, process isolation and network policy.

## License

[MIT](LICENSE) © 2026 dev-stratum.
