# Changelog

All notable changes to `agent-preflight` are documented in this file.

## [0.7.2] - 2026-12-31

### Isolated Action and a single-file offline CLI

**Action security update.** Upgrade to `dev-stratum/agent-preflight@v0.7.2` before scanning untrusted checkouts. Earlier versions could load Python modules from the project being checked or inherited search paths. All five commands now use the interpreter from a pinned setup step in isolated mode, with the Action's own source directory. Keep workflow permissions read-only and use a trusted copy of the Action.

Download `agent-preflight.pyz`, check its SHA-256 against `SHA256SUMS.txt`, then run the following command with Python 3.10 or newer.

```sh
python -I -S agent-preflight.pyz demo
```

The built-in example previews a text model change and shows why a speech migration still needs review. The demo runs entirely in memory. The download includes the full CLI and works without installing packages.

The release also includes `aibom.cdx.json` and `owasp-asi-scorecard.md`. The release workflow rebuilds all three assets from the tagged source and compares their bytes and checksums.

## [0.7.1] - 2026-12-30

### Complete reports for migration reviews

A short CI log can now accompany a complete scan. Use `--json-out` with any scan format, or `json-out` in the GitHub Action. The saved report keeps all findings in the selected scope even when `--max-findings` limits the display.

```bash
agent-preflight --format summary --json-out before.json --fail-on none --reference-date 2026-12-30 src
# Apply the migration, then scan the same paths again.
agent-preflight --format summary --json-out after.json --fail-on none --reference-date 2026-12-30 src
agent-preflight diff-reports before.json after.json --fail-on warning
```

### What changed

- `diff-reports --fail-on` gates new and escalated findings at the chosen severity. The default still includes notes. Inconsistent counts, truncated reports and mixed full, staged or diff modes return exit code 2.
- Python inventory follows local string assignments into request arguments and dictionaries. Custom retirement policies also cover matching dated snapshots. Both changes can surface deadlines missed by earlier inventory runs.
- CycloneDX records the policy date alongside the tool version. This changes the serial number when the reference date changes.
- The CLI checks output paths for conflicts and prepares reports in temporary files before replacing existing reports.

### Upgrading

Use `dev-stratum/agent-preflight@v0.7.1` in Actions or run the CLI from the tagged checkout. Existing reports without `scan_scope` are treated as full scans. Regenerate older staged or diff reports before comparing them. The seven-file bundle and the default scan threshold are unchanged.

### Release files

The AI-BOM covers this project's source, integrations and SDKs. The OWASP scorecard also includes the reviewed project instructions and CI workflows. Both use the tagged commit date. Download both reports and `SHA256SUMS.txt` to one directory and run `sha256sum --check SHA256SUMS.txt` there.

[Full changes](https://github.com/dev-stratum/agent-preflight/compare/v0.7.0...v0.7.1) · [Usage guide](https://github.com/dev-stratum/agent-preflight/blob/v0.7.1/README.md)

## [0.7.0] - 2026-12-29

### Review changes with less noise

- Use `--format summary` to group findings by rule, severity and file count. `--max-findings` now limits stdout details while preserving full gate totals, posture scores, Action outputs and sidecar reports.
- `--staged` reads the Git index. Staged and revision-based scans keep unchanged imports in scope. The new `agent-preflight-staged` hook runs once per commit.
- Scan JSON explains path filtering, downgrades, expired suppressions and baseline matches. Inline directives must be in real line comments.
- Baseline schema 2.0 counts occurrences and tracks severity. Legacy fingerprint lists still load. `diff-reports` highlights escalations, matches repeated findings individually and rejects incomplete reports.

### Plan migrations

- Pin the evaluation day with `--reference-date`. Use `inventory --production-only --fail-within 30` to gate upcoming and overdue migrations. The Markdown inventory includes deadlines and source locations.
- Scan and inventory now share configured model extraction for Codex profiles, Claude settings and other supported agent configurations.
- TypeScript request analysis separates API calls and scoped bindings and handles large tool definitions. Rust test annotations and Go value-only calls receive more precise handling.
- Codemods keep edits local to supported requests, leave ambiguous arguments for review and preserve source encoding markers and line endings.

### Verify results offline

- The CLI validates bundle exports before writing them. SARIF and Codex exports distinguish repeated occurrences and same-line diagnostics. Identities can change when upgrading from 0.6.x.
- Reports use portable paths and redact selected sensitive evidence. CycloneDX 1.6 represents remote servers and endpoints as services, and its serial number reflects the inventory content.
- Lockfiles include supporting skill assets. CI checks the repository lock, and the release workflow uses a fixed date from the tagged commit for its three assets.
- MCP audits compare complete tool snapshots and report missing tools and malformed input. Python stream handling now joins nested Responses item IDs and accepts populated Anthropic input blocks.
- The strict benchmark uses the scan engine on 44 inert fixtures and checks 66 expected file/rule pairs plus cross-file evidence. The rule catalog remains at 25 rules across 13 coding-agent harnesses.

### Upgrade notes

Run `verify-lock` and review any newly tracked files before refreshing a lock. Review and regenerate old baselines to enable severity-aware matching. Missing targets, invalid policies and unreadable reports return exit code 2.

## [0.6.5] - 2026-12-29

### Added
- **Expanded NVD-verified Python & npm MCP CVE pack (`APF306`)**:
  - `fastmcp`: `CVE-2026-32871` (`< 3.2.0` SSRF) and `CVE-2026-156830` (`4.0.0 <= v < 4.2.8` authorization flaw; `3.4.17` on 3.x stays clean).
  - `mcp-atlassian`: `CVE-2026-27825` / `CVE-2026-27826` (`< 0.17.0` arbitrary file write/RCE & SSRF; `>= 0.22.0` recommended).
  - `model-context-shell`: `CVE-2026-160183` (unpatched allowlist bypass).
  - `@pulumi/mcp-server`: `CVE-2026-82515` (`0.1.6 <= v < 0.3.0` missing authentication, Dec 29, 2026).
  - `openclaw`: `CVE-2026-161555` (`<= 2026.12.23` `OpenShellFsBridge` host `.git`/hooks access, Dec 29, 2026).
- Updated `README.md` advisory coverage summary and added `tests/test_v065_cve_pack.py`.

## [0.6.4] - 2026-12-29

### Added
- **Python MCP dependency advisory scanner (`dep_scanner.py`)**: Scans `requirements*.txt` and `pyproject.toml` (`dependencies`, `optional-dependencies`, `dependency-groups`) offline using PEP 508 parsing and stdlib `parse_toml()`, handling extras (`mcp[cli]==1.28.0`), markers, `==`, `~=`, and `>=` floors without widening lockfile scope.
- Added `@coding-solo/godot-mcp` (actual npm package name) alongside `godot-mcp` for `CVE-2026-161559`.
- Added regression tests in `tests/test_v064_python_deps.py`.

## [0.6.3] - 2026-12-29

### Added
- **Data-driven `MCP_PACKAGE_ADVISORIES` table (`manifest_scanner.py`, `harness_scanner.py`)** covering `package.json`, `npx`/`uvx` MCP manifests, and Continue array-form `mcpServers`:
  - **`CVE-2026-160880`** (Dec 28, 2026 — CVSS 8.7): `@modelcontextprotocol/sdk` (`1.10.0 <= v < 1.30.1`, `2.0.0 <= v < 2.1.0`).
  - **`CVE-2026-161558`** (Dec 29, 2026 — CVSS 8.7): `@gongrzhe/server-gmail-autoauth-mcp` / `gmail-mcp-server` (`1.1.10`–`1.1.11` path traversal).
  - **`CVE-2026-161559`** (Dec 29, 2026 — CVSS 7.3): `godot-mcp` (`<= 0.1.1` unsafe reflection RCE).
  - **`CVE-2026-125271`** (AWS 2026-176): `awslabs.aws-api-mcp-server` (`0.2.13 <= v < 1.5.1` policy bypass).
- **Claude Code `sandbox.enabled: false` check (`APF307` ERROR)** in `.claude/settings*.json` (noting Dec 22 `resumption-2026-10-08` beta and Jan 5, 2027 experimental advisor sunset).
- Linked the published GitHub Marketplace listing (`https://github.com/marketplace/actions/agent-preflight-security-gate`) in `README.md`.
- Added regression tests in `tests/test_v063_dec29_cves.py`.

## [0.6.2] - 2026-12-29

### Changed
- **Real-world false-positive tuning from 49-repo OSS audit**: Added `is_non_production_path()` (using repo-relative paths so temp directories are never misclassified) and **`--strict-paths`** to `cli.py`.
- Default CLI scans now filter noisy production-only rules inside `tests/`, `test/`, `__tests__/`, `benches/`, `examples/`, `fixtures/`, `mocks/`, `testdata/`, and `*_test.*`/`*.test.*`/`*.spec.*` (`APF102`–`APF104`, `APF203`, `APF305`, and non-CVE `APF306`) and soften `APF302` there to a `NOTE` with an uncertainty label — while keeping all `CVE-*` advisories at full `ERROR` severity everywhere.
- Added regression tests in `tests/test_v062_fp_tuning.py`.

## [0.6.1] - 2026-12-28

### Fixed
- Fixed `.continue/config.yaml` dict-form `mcpServers` reporting findings against `"mcp.json"` at line `1` instead of the real file path and YAML line number.
- Added `APF303` STDIO shell-wrapper (`sh -c`, `cmd /c`, etc.) detection inside Continue's array-form `mcpServers`.
- Fixed `opencode.json` missing the shorthand string form `"permission": "allow"` (`APF307` ERROR).
- Added **`AGENTS.override.md`** (Codex CLI), **`.continue/config.json`** (legacy Continue), and **`.roo/rules/*.md`** (Roo Code) across scanning, inventory, and lockfiles.
- Updated `inventory.py` (and CycloneDX 1.6 AI-BOM) to include extensionless `.clinerules`/`.windsurfrules`/`.roorules`, Continue array-form `mcpServers`, and model IDs from `opencode.json`, `.aider.conf.yml`, and `.continue/config.yaml|json`.
- Added regression tests in `tests/test_v061_audit_fixes.py`.

## [0.6.0] - 2026-12-28

### Added
- **Full 13-harness security & migration coverage (`harness_scanner.py`)**:
  - **Gemini CLI / Antigravity CLI** (`.gemini/settings.json`, `GEMINI.md`, `.gemini/skills/**/*.md`): flags disabled `tools.sandbox`, `autoAccept: true`, `security.folderTrust.enabled: false`, `telemetry.logPrompts: true`, MCP configs, and hidden instruction attacks.
  - **OpenCode** (`opencode.json`): flags `permission."*" = "allow"` (overrides default `.env` deny rules), wildcard `bash` allow, `external_directory: "allow"`, and retired `provider/model` IDs.
  - **Continue** (`.continue/config.yaml`, `.continue/mcpServers/*`, `.continue/rules/*.md`): handles Continue's array-form `mcpServers` (incl. `CVE-2026-160880`, unpinned `npx`/`uvx`, `http://`, deprecated SSE) and retired `models[].model` IDs.
  - **Aider** (`.aider.conf.yml`, `CONVENTIONS.md`): flags `yes-always: true` and retired `model` / `weak-model` / `editor-model` IDs.
  - **Roo Code / Kilo Code** (`.roomodes`, `.roorules`, `.roo/mcp.json`): flags unrestricted `command` tool groups in `customModes`, hidden instruction attacks, and MCP configs.
  - **GitHub Copilot, Windsurf / Devin Desktop, and Cline rules** (`.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.windsurfrules`, `.windsurf/rules/*.md`, `.devin/rules/*.md`, `.clinerules`, `.clinerules/*.md`).
- **Harness inventory & lockfile integration**: Added `agent_harnesses` to `inventory` (JSON + Markdown), `supported_harnesses_count: 13` to `doctor`, and automatic lockfile coverage (`lock`/`verify-lock`) across all new harness files.
- Added comprehensive tests in `tests/test_v060_harnesses.py`.

## [0.5.10] - 2026-12-28

### Fixed
- Updated `action.yml` `name` to `"Agent Preflight Security Gate"` (unique Marketplace name) and shortened `description` to 115 characters (under GitHub Marketplace's 125-character limit).
- Removed hardcoded `0.5.9` version literal from `tests/test_v059_cve_and_guards.py`.
- Added `tests/test_v0510_marketplace.py` verifying Marketplace metadata constraints.

## [0.5.9] - 2026-12-28

### Added
- **`CVE-2026-160880` (CVSS 8.7) detection (`APF306`)**: Flags vulnerable `@modelcontextprotocol/sdk` versions (`1.10.0 <= v < 1.30.1` and `2.0.0 <= v < 2.1.0`, unbounded Streamable HTTP POST/JSON-RPC batch DoS) in `package.json` (`dependencies`/`devDependencies`, without altering lockfile scope) and pinned MCP server launchers.
- **Batch DoS cap in `StreamToolCallGate` (`stream_gate.py`)**: Added backward-compatible `max_tool_calls: int = 64` guard alongside `max_buffer_bytes` in Python.
- **Anthropic Dec 22 analytics breaking-change note (`APF009`, Python + TS/JS)**: Notes nullable `model`/`product`/`context_window` fields when `/organizations/usage_report` or `/organizations/cost_report` is referenced in Anthropic-scoped code (also noting Claude Code experimental advisor sunset Jan 5, 2027 and auto mode changes Feb 16, 2027).
- Added regression tests in `tests/test_v059_cve_and_guards.py`.

## [0.5.8] - 2026-12-24

### Changed
- Cleaned up GitHub Languages detection in `.gitattributes` by excluding `sdks/**/*.json`, `sdks/**/*.toml`, and `sdks/**/*.mod` so the sidebar reflects only Python, Rust, TypeScript, and Go.
- Redesigned the `README.md` hero section for readability (concise tagline + scannable `At a Glance` table, removing dense bold paragraph walls).
- Added `sdks/README.md` documenting offline test commands and parity guarantees for the TypeScript, Go, and Rust runtime SDKs.
- Synced version `0.5.8` across `pyproject.toml`, `models.py`, `sdks/typescript/package.json`, `sdks/rust/Cargo.toml`, and `README.md`.
- Added `tests/test_v058_polish.py` guarding Linguist exclusions, `sdks/README.md`, and README hero cleanliness.

## [0.5.7] - 2026-12-23

### Fixed
- Fixed `action.yml` failing with exit code 2 when `command: "posture"` or `command: "inventory"` runs without overriding default `format: "github"` (maps `"github"`/`"text"` → `"markdown"` automatically).
- Fixed `gpt-4o-2024-05-13` (and `ft:gpt-4o-2024-05-13:...`) shutdown date to **`2026-10-23`** instead of matching the later `2027-01-14` generic `gpt-4o` rule.
- Updated `gpt-image-1` → `gpt-image-2.5-sunburst`/`flare`, `gpt-image-1-mini`/`1.5` → `gpt-image-2.6-sunburst`/`flare`, `gpt-4o`/`gpt-4.1` notices → official `gpt-6-luna` (with tool/fine-tune caveats for `gpt-6.2-astra`), and `gpt-5.1` → `gpt-6.2-sol`.
- Updated `README.md` to reference `openai/codex-security` `0.15.0`.

### Added
- Completed all 9 models in OpenAI's Jan 20, 2027 audio/realtime retirement batch (`gpt-audio-mini`, `gpt-4o-audio`, `gpt-4o-mini-audio`, `gpt-4o-realtime`, `gpt-realtime-mini`, `gpt-4o-mini-realtime`).
- Added `thinking: {"type": "between_tools"}` HTTP 400 detection on `claude-opus-5-6`, `claude-sonnet-5-6`, and `claude-opus-5-5` (`APF009`, Python + TS/JS).
- Upgraded Claude 5.6 `output_config` `NOTE` to flag silent HTTP 200 `stop_reason='schema_enforcement_failed'` and added `thinking_delta` keepalive / non-streaming summary `NOTE` (no false positives on `5-5`).
- Added regression tests in `tests/test_v057_audit_fixes.py`.

## [0.5.6] - 2026-12-23

### Fixed
- Upgraded `action.yml` from the `v0.4.0` input set to full `v0.5.6` parity (`command` supporting `scan`/`posture`/`inventory`/`verify-lock`/`doctor`, `bundle-out`, `verify-deny-diff`, `no-config`, and outputs `owasp-asi-score` / `owasp-asi-grade`).
- Updated `cli.py` so `--github-output` always computes and emits `owasp_asi_score` and `owasp_asi_grade`.
- Fixed stale `APF001`–`APF306` rule range and missing `sdks` dogfood path in `CONTRIBUTING.md`.
- Synced `.codex/skills/agent-preflight/SKILL.md` with `posture` and `inventory --format cyclonedx`.
- Added `Changelog` URL to `pyproject.toml` and synced `0.5.6` across Python, TypeScript, Rust, and `README.md`.

### Added
- `.github/workflows/release.yml` now attaches deterministic `aibom.cdx.json`, `owasp-asi-scorecard.md`, and `SHA256SUMS.txt` artifacts to every published GitHub Release.
- Added `Pairing With OpenAI Codex Security`, `Verification & Benchmarks`, and `Limitations & Non-Goals` sections to `README.md`.
- Added `tests/test_v056_polish.py` guarding all fixes above.

## [0.5.5] - 2026-12-23

### Added
- **OWASP Top 10 for Agentic Applications (2026) Engine (`owasp_asi.py`)**: Maps all 25 rules (`APF001`–`APF308`) to `ASI01`–`ASI10`, computes deterministic 0–100 posture scores and grades (`A`–`F`), adds **`agent-preflight posture`**, and embeds `owasp_asi` tags in SARIF 2.1.0, JSON, and HTML reports.
- **Cross-File Attack-Chain / Lethal-Trifecta Correlator (`attack_chains.py`)**: Synthesizes 5 deterministic multi-step exploit paths (`CHAIN-001`–`CHAIN-005`) across code, Skills, MCP configs, `codex.toml`, and CI workflows — rendered in JSON, Markdown, `posture`, and offline HTML reports.
- **Standards-Native CycloneDX 1.6 AI-BOM (`cyclonedx.py`)**: Added `agent-preflight inventory --format cyclonedx` and built-in schema validation outputting reproducible `aibom.cdx.json` (models, MCP services, Agent Skills — never reading secret values).
- **OpenAI Codex `requirements.toml` / `codex.toml` `deny_read` policy check (`APF307`)**: Aligns with OpenAI's Codex Security Cookbook by flagging missing `deny_read` protections (`**/.env*`, `**/id_*`, `**/.aws/**`, `**/.kube/**`) on `requirements.toml` and on `read-only`/`workspace-write` `codex.toml` profiles.
- Expanded `--bundle-out` to write 7 offline artifacts (`report.html`, `report.sarif`, `codex-findings.csv`, `codex-findings.json`, `ai-bom.md`, `aibom.cdx.json`, `owasp-asi-scorecard.md`).
- Upgraded `agent-preflight doctor` to verify CycloneDX 1.6 AI-BOM schema validity and 100% OWASP ASI rule mapping coverage.
- Refreshed `README.md` with 30-second Quickstart, OWASP ASI rule table, Attack Chains, and CycloneDX docs.
- Added comprehensive regression tests in `tests/test_v055_flagship.py`.

## [0.5.4] - 2026-12-23
- Added MCP `2026-07-28` removed RPC checks (`DEPRECATED_MCP_METHODS`), OpenAI self-serve fine-tuning cutoff (`/v1/fine_tuning/jobs`, `fine_tuning.jobs.create()`), Anthropic `X-Api-Key` scoping & `bedrock-mantle` notes.

## [0.5.3] - 2026-12-23
- Added `gpt-4o-transcribe-diarize` & `/v1/audio/translations` (`2027-02-26`), `ce-plugins-2026-09-01` stale beta, Claude 5.6 legacy `thinking.budget_tokens` HTTP 400 checks, `output_config` note, and GitHub Dec 2 `pull_request_target` note.

## [0.5.2] - 2026-12-21
- Achieved full 4-runtime `McpToolFirewall` parity (Unicode Tag smuggling + RFC 9207 `validate_oauth_issuer`), official `gpt-6.3-astra` `reasoning.experimental.persistent` checks (Python + TS/JS), `claude-3-haiku` / `tts-1-hd` corrections, restored Pre-commit docs, and added version-sync guard tests.

## [0.5.1] - 2026-12-21
- Added Dec 21 Claude 5.6 always-on thinking, `claude-haiku-5-5` 100K 5x cliff, stale betas, `CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR=1`, official replacements, and dedicated release/manual macOS smoke job.

## [0.5.0] - 2026-12-21
- Unified platform: coding-agent lockfile, `APF307`/`APF308`, 8 languages, expiring owner suppressions, report diff, audit bundle, and native zero-dep TS/Go/Rust SDKs.

## [0.4.0] - 2026-12-20
- Added `inventory`, `audit-mcp`, `doctor`, offline HTML reports, polyglot cross-file taint, `ft:` fine-tunes, `dall-e-2`/`3`, editor MCP configs, and `.gitignore`/`.preflightignore`.

## [0.3.1] - 2026-12-19
- Added `identity.anchor`, `scanId`, `informational` enum, positional `codex-security scan import` docs, and automated `release.yml`.

## [0.3.0] - 2026-12-19
- Fixed `codex-csv` 13-col headers, added `APF009`, `APF306`, `structured_data.py`, `clike_lexer.py`, AST codemods, delayed rug-pull `McpToolFirewall`, hunk-level `--diff`, and `integrations/`.

## [0.2.1] - 2026-12-17
- Date-aware retirement status, cross-file literal constants, benchmarks, `.pre-commit-hooks.yaml`, `.preflight.json`, and `markdown-pr`.

## [0.2.0] - 2026-11-30
- Expanded to 21 rules across Python, TS/TSX/JS, Go, Rust, MCP configs, Skills, and GitHub Actions YAML.

## [0.1.0] - 2026-11-24
- Initial zero-dependency release.
