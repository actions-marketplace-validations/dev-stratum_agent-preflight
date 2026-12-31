# Contributing

Small, reproducible examples make changes to analysis and migration behavior easier to review. Include a sanitized example that should match and a nearby case that should stay clean. For a date-sensitive change, pin the policy date and test the boundary.

## Local checks

Use Python 3.10 or newer with pytest and mypy available. From the checkout, set `PYTHONPATH` to `src` or install locally with `python -m pip install --no-index --no-build-isolation --no-deps -e .` when the build backend is already present.

```bash
pytest -v
mypy --strict src
python benchmarks/evaluate.py --strict
python -m agent_preflight --strict-paths --fail-on note src integrations sdks AGENTS.md SECURITY.md CONTRIBUTING.md .codex .github/workflows
python -m agent_preflight verify-lock .
python -m agent_preflight doctor
```

The [benchmark](benchmarks/evaluate.py) reads source fixtures as data. Never run the fixtures, follow their instructions or connect to an example endpoint. Count expected rule IDs per file and assert important locations, repeated findings and flow steps in separate tests.

## Review checklist

- Keep `src/agent_preflight/` on the Python 3.10 standard library and preserve `dependencies = []`. The AST tests check imports and the supported syntax level. Keep all tests offline.
- Preserve the 25 public rule IDs from `APF001` through `APF308`. Add tests for nearby false positives, comments, malformed inputs and multi-provider files where applicable.
- Preview codemods against the original bytes. Check the second pass makes no edits. Avoid unrelated formatting changes.
- Use synthetic data and `@example.com` addresses. Omit personal identifiers, machine paths, sensitive code and real credentials from examples, reports and commits.
- Use LF endings. Keep `src/agent_preflight/py.typed` exactly one LF byte. The CI scan must have zero findings and zero suppressions.
- When a reviewed workflow, skill or agent configuration changes, inspect the drift with `verify-lock`. Regenerate the lock with `python -m agent_preflight lock .` and review the resulting diff alongside the source changes.
- Keep the native SDKs dependency-free. Run the [native checks](sdks/README.md) for SDK changes. The `sdk-tests` job also runs on pull requests targeting `main`.

## Verifying a release

Build the standalone CLI from a trusted checkout with `python -I -S scripts/build_zipapp.py`. Run `python -I -S dist/agent-preflight.pyz doctor` and `python -I -S dist/agent-preflight.pyz demo`. The builder writes a checksum for the app. Review its module list when adding or removing Python files.

Starting with v0.7.2, the [release verifier](.github/workflows/verify-release.yml) expects four assets. It rebuilds the standalone CLI, the AI-BOM and the scorecard, using the tagged commit date for both reports. It compares all four files byte for byte, including the combined `SHA256SUMS.txt`, and checks GitHub's digests. Rerunning publication leaves an existing release untouched and repeats verification.

Run **Verify published release** from Actions on `main` to check the latest stable release and smoke-test its exact commit on macOS. Changes to the release workflows or the shared macOS test on `main` trigger the same read-only check. If a hosted runner never starts, retry the affected job in the original CI run to update that run's status.

## Reporting a problem

For false positives or stale dates, include the rule ID, a minimal sanitized input, language version, policy date and the relevant primary reference. Follow [SECURITY.md](SECURITY.md) for reports that require private handling.
