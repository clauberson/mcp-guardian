"""Review explicit synthetic or operator-sanitized capability declarations offline."""
import argparse
import json
import re
from pathlib import Path

from mcp_guardian import MAX_BYTES, load_config
from mcp_guardian_review import MAX_ENTRIES, SafeParser

CAPABILITIES = ("read", "write", "delete", "execute", "network", "credential_access")
STATES = ("declared", "not_declared", "unknown")
IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def normalize_manifest(data):
    if (not isinstance(data, dict) or set(data) != {"schema_version", "tools"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["tools"], list) or len(data["tools"]) > MAX_ENTRIES):
        raise ValueError("invalid manifest")
    tools = {}
    for item in data["tools"]:
        if (not isinstance(item, dict) or set(item) != {"server_id", "tool_id", "capabilities"}
                or any(not isinstance(item[k], str) or not IDENTIFIER.fullmatch(item[k])
                       for k in ("server_id", "tool_id"))
                or not isinstance(item["capabilities"], dict)
                or not set(item["capabilities"]) <= set(CAPABILITIES)
                or any(value not in STATES for value in item["capabilities"].values())):
            raise ValueError("invalid tool declaration")
        key = (item["server_id"], item["tool_id"])
        if key in tools:
            raise ValueError("duplicate tool declaration")
        tools[key] = {cap: item["capabilities"].get(cap, "unknown") for cap in CAPABILITIES}
    return tools


def compare_manifests(before, after):
    old, new = normalize_manifest(before), normalize_manifest(after)

    def entry(key):
        return {"server_id": key[0], "tool_id": key[1]}

    added = [dict(entry(key), capabilities=new[key]) for key in sorted(new.keys() - old.keys())]
    removed = [dict(entry(key), capabilities=old[key]) for key in sorted(old.keys() - new.keys())]
    changed = []
    for key in sorted(old.keys() & new.keys()):
        changes = [{"capability": cap, "before": old[key][cap], "after": new[key][cap]}
                   for cap in sorted(CAPABILITIES) if old[key][cap] != new[key][cap]]
        if changes:
            changed.append(dict(entry(key), changes=changes))
    return {"schema_version": 1, "kind": "declared_capability_diff",
            "trust": "unverified_operator_declarations", "enforcement": False,
            "added": added, "removed": removed, "changed": changed}


def read_manifest(path):
    with path.open("rb") as stream:
        return load_config(stream.read(MAX_BYTES + 1))


def main():
    parser = SafeParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--sanitized-stable-ids", action="store_true", required=True,
                        help="Confirm input identifiers are stable, nonsecret labels.")
    args = parser.parse_args()
    try:
        report = compare_manifests(read_manifest(args.before), read_manifest(args.after))
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: invalid or unsupported manifest\n")
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
