"""Local, read-only MCP configuration inventory."""
import argparse
import json
from pathlib import Path

MAX_BYTES = 1024 * 1024

def inventory(data):
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        raise ValueError("expected mcpServers object")
    servers = []
    for name, config in sorted(data["mcpServers"].items()):
        if not isinstance(name, str) or not name or not isinstance(config, dict):
            raise ValueError("invalid server declaration")
        transport = "unknown"
        if isinstance(config.get("command"), str):
            transport = "stdio"
        elif isinstance(config.get("url"), str):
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
        if len(raw) > MAX_BYTES:
            raise ValueError("configuration too large")
        report = inventory(json.loads(raw))
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: unreadable or invalid configuration\n")
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
