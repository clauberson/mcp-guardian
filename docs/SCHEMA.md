# Output Schema and CLI Exit Codes

## JSON Output (`schema_version: 1`)

`mcp_guardian.py` emits a single deterministic JSON object to `stdout` (`ensure_ascii=True`, `sort_keys=True`), with `servers` sorted lexicographically by `name`:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "MCP Guardian Inventory Report",
  "type": "object",
  "required": ["schema_version", "servers"],
  "additionalProperties": false,
  "properties": {
    "schema_version": {
      "type": "integer",
      "const": 1
    },
    "servers": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["name", "transport"],
        "additionalProperties": false,
        "properties": {
          "name": {
            "type": "string",
            "minLength": 1
          },
          "transport": {
            "type": "string",
            "enum": ["stdio", "remote", "unknown"]
          }
        }
      }
    }
  }
}
```

Only `name` and `transport` are included in the output; `command`, `url`, `args`, and `env` values are never emitted.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success: configuration parsed and inventory JSON written to `stdout`. |
| `2` | Failure: missing/unreadable file, invalid JSON, invalid configuration shape, file exceeding `MAX_BYTES` (1 MiB), or invalid CLI arguments. |
