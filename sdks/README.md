# Runtime SDKs

Use `StreamToolCallGate` to assemble a single response and `McpToolFirewall` to review tool definitions and arguments before invoking a tool. Both components run in-process. The Python, TypeScript, Go and Rust implementations have no third-party runtime dependencies.

## Integration sequence

1. Create a firewall with your workspace and approved tool policy. Pin trusted tool definitions and compare fresh definitions on later turns. The pin covers the name, description and input schema.
2. Create a fresh stream gate for each response. Feed only the event shapes supported by the adapter. On any error, discard the batch.
3. Wait for a successful completion marker and finalize once. Parse any raw JSON and validate the argument object against the tool's schema in your application.
4. Inspect the tool call and current definition with the firewall. Enforce application permissions and resource limits before dispatch.

| Runtime | Stream input and output | Firewall methods |
| --- | --- | --- |
| [Python](../src/agent_preflight/stream_gate.py) | `feed` and `finalize`, or `guard_tool_stream`. Accepts Responses function calls with nested or top-level item IDs, first-choice Chat deltas, Anthropic tool-use blocks and direct `mcp.tool_call` events. Returns decoded argument dictionaries. | `pin_tools`, `verify_tools`, `inspect_call` |
| [TypeScript](typescript/src/) | `feed` and `finalize`. Accepts normalized Responses, first-choice Chat deltas, Anthropic tool-use blocks and `mcp.tool_call`. Returns decoded objects. | `pinTools`, `verifyTools`, `inspectCall` |
| [Go](go/) | `Feed` and `Finalize`. Accepts normalized Responses and Anthropic argument deltas. Chat handling recognizes finish markers only. Adapt Chat arguments and direct MCP calls before dispatch. | `PinTools`, `VerifyTools`, `InspectCall` |
| [Rust](rust/src/) | Translate provider events into `register_tool`, `push_args_delta` and `mark_terminal`. `finalize` checks object framing and balance and returns `raw_json_args`. Use a complete JSON decoder before inspecting arguments. | `pin_tools`, `verify_tools`, `inspect_call` |

For TypeScript and Go, filter out non-call output items and supply a consistent top-level `item_id` across Responses events. Retain the mapping to the provider's call ID in your adapter. Pinning and state-handle APIs are local to each implementation. Keep signing keys in application-managed secret storage.

The firewalls also expose issuer checks and principal-bound state handles. Application code owns identity, key rotation, authorization, tool schemas and the execution environment. A successful stream result alone never grants permission to run a tool.

## Offline tests

Run these from the repository root with the corresponding toolchains already installed.

```bash
node --test sdks/typescript/test/firewall.test.ts
(cd sdks/go && go vet ./... && go test -v ./...)
(cd sdks/rust && cargo test --offline)
```

For Node versions that require explicit type stripping, use `node --experimental-strip-types --test sdks/typescript/test/firewall.test.ts`. See [integrations](../integrations/) for standalone client and gateway examples.
