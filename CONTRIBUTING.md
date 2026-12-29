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

## Reporting a problem

For false positives or stale dates, include the rule ID, a minimal sanitized input, language version, policy date and the relevant primary reference. Follow [SECURITY.md](SECURITY.md) for reports that require private handling.
