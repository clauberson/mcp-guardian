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


def inventory(data, *, config_format="mcpservers", redact_aliases=False):
    keys = {"mcpservers": "mcpServers", "vscode": "servers"}
    if config_format not in keys or not isinstance(data, dict):
        raise ValueError("invalid configuration format")
    key = keys[config_format]
    declarations = data.get(key)
    if not isinstance(declarations, dict):
        raise ValueError("expected server declarations")
    if any(not isinstance(name, str) or not name or not isinstance(config, dict)
           for name, config in declarations.items()):
        raise ValueError("invalid server declaration")
    servers = []
    for index, (name, config) in enumerate(sorted(declarations.items()), 1):
        transport = "unknown"
        if "command" in config and "url" in config:
            pass
        elif isinstance(config.get("command"), str) and config["command"].strip():
            transport = "stdio"
        elif isinstance(config.get("url"), str) and config["url"].strip():
            transport = "remote"
        if config_format == "vscode" and "type" in config:
            declared = config["type"]
            if not ((declared == "stdio" and transport == "stdio") or
                    (declared in ("http", "sse") and transport == "remote")):
                transport = "unknown"
        servers.append({"name": f"server-{index:08d}" if redact_aliases else name,
                        "transport": transport})
    return {"schema_version": 1, "servers": servers}


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "error: invalid CLI arguments\n")


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--format", choices=("mcpservers", "vscode"),
                        default="mcpservers", dest="config_format")
    parser.add_argument("--redact-aliases", action="store_true")
    args = parser.parse_args()
    try:
        with args.config.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        report = inventory(load_config(raw), config_format=args.config_format,
                           redact_aliases=args.redact_aliases)
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: unreadable or invalid configuration\n")
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
