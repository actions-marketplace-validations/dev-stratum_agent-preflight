# agent-preflight

[![CI](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-stratum/agent-preflight/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

Find retiring AI models in your code and preview migration edits offline.

[Download agent-preflight.pyz](https://github.com/dev-stratum/agent-preflight/releases/download/v0.7.2/agent-preflight.pyz) · [Release notes and checksums](https://github.com/dev-stratum/agent-preflight/releases/tag/v0.7.2) · [GitHub Action](#github-action) · [Full guide](docs/usage.md)

## 60-second demo

Download the single file above. Check its SHA-256 against `SHA256SUMS.txt` on the release page. In PowerShell, run `(Get-FileHash -Algorithm SHA256 agent-preflight.pyz).Hash` to see the value.

With Python 3.10 or newer, run this command in the download folder. No installation, API key or network connection is needed to run it.

```sh
python -I -S agent-preflight.pyz demo
```

The demo scans two built-in Python calls as of December 31, 2026, previews a change in memory and scans again. It leaves your files alone.

| Sample line | API shutdown | What the second scan shows |
| --- | --- | --- |
| 1 · `gpt-4.1-mini` | Jan 14, 2027 | The warning clears after previewing `gpt-6-luna`. |
| 2 · `gpt-4o-mini-tts` | Jan 6, 2027 | The warning stays. The replacement needs the Realtime API. |

Check the [OpenAI schedule](https://developers.openai.com/api/docs/deprecations) and test your application's behavior before switching models.

## At a Glance

To check your own project, put the verified download in the project root and run the first command there. It lists deadlines and file locations, excluding recognized test and example paths.

```sh
python -I -S agent-preflight.pyz inventory --production-only .
```

| Next step | Command |
| --- | --- |
| Preview supported edits without writing files | `python -I -S agent-preflight.pyz --fix-dry-run --allow-model-migrations .` |
| Check staged Git changes | `python -I -S agent-preflight.pyz --staged .` |
| Review security findings by rule | `python -I -S agent-preflight.pyz --format summary .` |
| Verify the download's built-in checks | `python -I -S agent-preflight.pyz doctor` |

The [CLI guide](docs/usage.md) covers source installs, report comparison, configuration, agent file locks and the pre-commit hook (`rev: v0.7.2`). Scans read files as data. The CLI uses the Python standard library, sends no telemetry and makes no model calls.

## GitHub Action

Save this workflow as `.github/workflows/preflight.yml`. It reports upcoming and past model retirements on pull requests. Findings are informational. Input errors still fail the check.

```yaml
name: Model deadlines
on: pull_request
permissions:
  contents: read
jobs:
  deadlines:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: dev-stratum/agent-preflight@v0.7.2
        with:
          only-rules: "APF001"
          no-config: "true"
          fail-on: "none"
```

For a required check, pin the [Action](https://github.com/marketplace/actions/agent-preflight-security-gate) to a reviewed full commit and set `fail-on` to `warning`. Keep secrets out of pull request jobs. GitHub downloads the Action and sets up Python before the offline scan. [All inputs and outputs](action.yml)

## What It Checks (25 Rules)

- [Migration and security rules](src/agent_preflight/rules.py) cover OpenAI and Anthropic API changes, unsafe data flows, MCP settings and dependencies, and coding agent configuration.
- Coverage varies across Python, JavaScript/TypeScript, Go, Rust, shell, Dockerfiles, Java and C#. The [runtime SDKs](sdks/README.md) check streamed tool calls in TypeScript, Go and Rust.
- [Reports](docs/usage.md#reports-and-github-actions) include SARIF, CycloneDX 1.6, OWASP Agentic Top 10 posture and Codex Security exports. The offline format checks use `openai/codex-security` 0.15.0 as a reference. Run `cs dependency alerts` separately.

## Limitations & Non-Goals

Static checks can miss dynamic values. A dependency match needs verification against the installed version and how it is used. Check dates against current provider guidance. Review reports before sharing them, since they can include filenames and code.

[Contributing and benchmarks](CONTRIBUTING.md) · [Private security reporting](SECURITY.md) · [MIT license](LICENSE)
