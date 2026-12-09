# ADR-002: explicit offline capability declarations

Status: proposed for human review (#7; partial #4). Keep the scanner offline. Ingest only a user-supplied strict JSON document using the project-owned v1 manifest schema. This is not an MCP tools/list response, attestation or discovery protocol.

Each tool has stable, operator-sanitized server_id and tool_id (ASCII letters, digits, underscore, dot, hyphen, 1–64 characters) and a capabilities object. Allowed capabilities: read, write, delete, execute, network, credential_access. Values: declared, not_declared, unknown. Omitted capability evidence is unknown. Even not_declared does not prove absence. Unknown fields, duplicates and unsupported values fail closed at ingestion. Limits: 256 tools, 1 MiB and depth 64. Compare only like-for-like stable identifiers.

Free text descriptions, prompts, schemas, commands, arguments, URLs, credentials and arbitrary metadata are rejected, not evaluated or copied. Identifiers may still encode secrets; operators must sanitize them and explicitly confirm stable nonsecret labels. No automatic sanitization guarantee. Tool-provided annotations and manifests can be deceptive; trust is unverified, and no authorization is derived from them. No tools executed, no endpoint connections, no LLM processing. This avoids interpreting prompt injection as instructions, not all possible downstream injection.

Reports list added/removed declarations and changed capability states; sorted deterministic output. No live detection, proof of actual behavior, or integrity guarantee. Inventory diff and manifest diff are separate evidence surfaces. A human review is required before acceptance. A future authenticated runtime observation contract must be separately designed.

Run with synthetic fixtures:
    python -m mcp_guardian_manifest examples/manifest-before.json examples/manifest-after.json --sanitized-stable-ids

Schema: schemas/capability-manifest-v1.json. Exit 0 review completed; 2 invalid input/arguments. Reports may contain approved identifiers; review before sharing.
