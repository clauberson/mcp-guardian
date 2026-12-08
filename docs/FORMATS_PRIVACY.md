# Offline input formats and privacy

Select an input explicitly; no client discovery, variable interpolation, connection or command execution.

- `--format mcpservers` (default): strict JSON with `mcpServers` object, compatible with the local Claude Desktop command/args declaration shape. Reference: https://py.sdk.modelcontextprotocol.io/get-started/real-host/
- `--format vscode`: strict JSON with `servers` object, for the editor-managed legacy VS Code mcp.json format. This is not a claim of support for the newer Copilot harness or every VS Code configuration. Reference: https://code.visualstudio.com/docs/agents/reference/mcp-configuration
- JSONC comments, trailing commas, discovery, variable expansion, inherited configuration, OAuth behavior and client-specific settings are unsupported. Only declaration shape and transport hints are inspected. Unknown fields are ignored, not verified. Conflicting or unsupported transport hints are unknown.
- Output schema v1 remains unchanged. Only aliases and normalized transport are emitted. Neither command, args, environment values, headers nor endpoint URLs are emitted.
- `--redact-aliases` replaces aliases with sequential labels in sorted alias order. No raw aliases are copied in that mode. This is pseudonymization, not anonymity: counts, ordering and transports can still reveal information. Labels are snapshot-local and can shift when servers are added or removed; do not use redacted labels for cross-snapshot identity comparison.
- Default alias output can be sensitive. Review all reports before sharing. Error diagnostics for invalid inputs and CLI arguments omit raw data. Shell history and operating-system diagnostics are outside this guarantee.

Example: `python3 -m mcp_guardian --format vscode --redact-aliases examples/vscode.json`
