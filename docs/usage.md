# Using agent-preflight

[60-second demo](../README.md#60-second-demo) · [CLI examples](#review-a-change) · [Configuration](#configure-noise-controls) · [Reports](#reports-and-github-actions)

These examples use the installed `agent-preflight` command. With the single-file download, use `python -I -S agent-preflight.pyz` in its place.

## From a checkout

From the root of a trusted checkout on Python 3.10 or newer, build and try the same file used in the release.

```sh
python -I -S scripts/build_zipapp.py
python -I -S dist/agent-preflight.pyz doctor
python -I -S dist/agent-preflight.pyz demo
```

For a reusable command in an environment with setuptools 77 or newer already available, install the checkout locally.

```sh
python -m pip install --no-index --no-build-isolation --no-deps .
```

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

See the [complete read-only workflow](../README.md#github-action) and [available inputs](../action.yml). To limit the scan to changed lines, check out the full history and set `diff-ref` to the local base revision. Use the inventory command on the whole project to find deadlines in unchanged files.

### Pre-commit hook

After installing pre-commit separately, add this entry to your pre-commit configuration.

```yaml
repos:
  - repo: https://github.com/dev-stratum/agent-preflight
    rev: v0.7.2
    hooks:
      - id: agent-preflight-staged
```

The `agent-preflight` hook remains available for filename-based checks.
