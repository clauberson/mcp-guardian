# Versioned inventory and CLI contract

Refs #3. This supplements the external contribution in PR #8 without changing its branch or duplicating its proposed file paths. Inventory schema version 1 is specified in schemas/inventory-v1.json. The inventory report contains only schema_version and servers; server entries contain name and transport. Names are ordered lexically by input alias, or replaced with sequential pseudonyms if requested. The same input and options produce the same JSON. Unique aliases and deterministic ordering are runtime invariants beyond the JSON Schema. Redaction is snapshot-local, not a stable cross-report identifier.

Inventory CLI: exit 0 on report generation or help; exit 2 for invalid input or usage. Review CLI also supports exit 3 when selected policy findings are present. Manifest comparator returns 0 or 2. Findings are not live authorization. Invalid input emits generic diagnostics without raw config data.

Offline boundary: no command execution, interpolation, endpoint connection or auto-discovery. Tests here instrument subprocess and socket operations and assert absence of calls while the actual CLI entry point reads a synthetic file. These tests are not a general operating-system sandbox or proof about arbitrary future dependencies. PR #8 remains subject to independent review; do not close it automatically.
