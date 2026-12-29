# Security Policy

## Reporting a vulnerability

Use [GitHub Private Vulnerability Reporting](https://github.com/dev-stratum/agent-preflight/security/advisories/new) for sensitive reports. Keep them out of public issues.

Include the affected version or commit, minimal offline input, expected behavior, observed result and impact. Use sanitized data. Remove credentials, account identifiers, private project names and machine-specific paths.

## Handling local data

The scanner uses the Python standard library and runs locally without telemetry or outbound network imports. It reads source, configuration and, when requested, local Git objects. Treat scanned content and sample tool metadata as untrusted data.

Review reports and diffs before sharing them. Diagnostics can include file paths, source excerpts, model names, tool metadata and endpoint origins. The CLI masks selected sensitive evidence. It cannot identify every confidential value. Keep generated artifacts in an access-controlled location.

Review lockfile changes with the underlying configuration. A matching digest establishes that content matches a reviewed snapshot. The trust decision belongs to the reviewer.

Security fixes target a minor or patch release with regression coverage in the offline suite.
