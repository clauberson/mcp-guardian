"""Local, read-only MCP configuration inventory."""
import argparse
import json
from pathlib import Path

MAX_BYTES = 1024 * 1024
MAX_DEPTH = 64


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("nonstandard JSON constant")


def load_config(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("configuration too large")
    try:
        data = json.loads(raw, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except RecursionError:
        raise ValueError("configuration nesting too deep") from None
    pending = [(data, 1)]
    while pending:
        value, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise ValueError("configuration nesting too deep")
        if isinstance(value, dict):
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)
    return data


def inventory(data):
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        raise ValueError("expected mcpServers object")
    servers = []
    for name, config in sorted(data["mcpServers"].items()):
        if not isinstance(name, str) or not name or not isinstance(config, dict):
            raise ValueError("invalid server declaration")
        transport = "unknown"
        if "command" in config and "url" in config:
            pass  # Conflicting declarations are not evidence of either transport.
        elif isinstance(config.get("command"), str) and config["command"].strip():
            transport = "stdio"
        elif isinstance(config.get("url"), str) and config["url"].strip():
            transport = "remote"
        servers.append({"name": name, "transport": transport})
    return {"schema_version": 1, "servers": servers}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        with args.config.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        report = inventory(load_config(raw))
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: unreadable or invalid configuration\n")
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
