"""Offline review of explicit inventory snapshots; never an enforcement gateway."""
import argparse
import json
from pathlib import Path

from mcp_guardian import MAX_BYTES, load_config

TRANSPORTS = ("stdio", "remote", "unknown")
MAX_ENTRIES = 256
MAX_IDENTIFIER = 128


def normalize_snapshot(data):
    if (not isinstance(data, dict) or set(data) != {"schema_version", "servers"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["servers"], list)
            or len(data["servers"]) > MAX_ENTRIES):
        raise ValueError("invalid or unsupported snapshot schema")
    entries = {}
    for item in data["servers"]:
        if (not isinstance(item, dict) or set(item) != {"name", "transport"}
                or not isinstance(item["name"], str) or not 1 <= len(item["name"]) <= MAX_IDENTIFIER
                or item["name"] in entries or item["transport"] not in TRANSPORTS):
            raise ValueError("invalid or unsupported server declaration")
        entries[item["name"]] = item["transport"]
    return entries


def compare_snapshots(before, after):
    old, new = normalize_snapshot(before), normalize_snapshot(after)
    added = [{"name": n, "transport": new[n]} for n in sorted(new.keys() - old.keys())]
    removed = [{"name": n, "transport": old[n]} for n in sorted(old.keys() - new.keys())]
    changed = [{"name": n, "before": old[n], "after": new[n]}
               for n in sorted(old.keys() & new.keys()) if old[n] != new[n]]
    return {"schema_version": 1, "kind": "inventory_diff",
            "added": added, "removed": removed, "changed": changed,
            "unknown_before": sorted(n for n in old if old[n] == "unknown"),
            "unknown_after": sorted(n for n in new if new[n] == "unknown"),
            "capability_evidence": "unavailable"}


def validate_policy(data):
    if (not isinstance(data, dict) or set(data) != {"schema_version", "rules"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["rules"], list)
            or len(data["rules"]) > MAX_ENTRIES):
        raise ValueError("invalid or unsupported policy schema")
    rules = []
    ids = set()
    for rule in data["rules"]:
        if not isinstance(rule, dict):
            raise ValueError("invalid rule")
        if not {"id", "effect", "match"} <= set(rule) or set(rule) != {"id", "effect", "match"}:
            raise ValueError("invalid or unsupported rule fields")
        rule_id, effect, match = rule["id"], rule["effect"], rule["match"]
        if (not isinstance(rule_id, str) or not 1 <= len(rule_id) <= MAX_IDENTIFIER or rule_id in ids
                or effect not in ("allow", "deny") or not isinstance(match, dict)
                or not match or not set(match) <= {"name", "transport"}):
            raise ValueError("invalid rule")
        if "name" in match and (not isinstance(match["name"], str) or not 1 <= len(match["name"]) <= MAX_IDENTIFIER):
            raise ValueError("invalid rule match")
        if "transport" in match and match["transport"] not in TRANSPORTS:
            raise ValueError("invalid rule match")
        ids.add(rule_id)
        rules.append(rule)
    return sorted(rules, key=lambda rule: rule["id"])


def evaluate_policy(snapshot, policy):
    entries, rules = normalize_snapshot(snapshot), validate_policy(policy)
    findings = []
    for name, transport in sorted(entries.items()):
        evidence = {"name": name, "transport": transport}
        matched = [r for r in rules if all(evidence[k] == v for k, v in r["match"].items())]
        denies = [r["id"] for r in matched if r["effect"] == "deny"]
        allows = [r["id"] for r in matched if r["effect"] == "allow"]
        if denies:
            decision = "deny"
        elif transport == "unknown":
            decision = "unknown"
        elif allows:
            decision = "allow"
        else:
            decision = "unknown"
        findings.append({"evidence": evidence, "decision": decision,
                         "deny_rule_ids": denies, "allow_rule_ids": allows})
    return {"schema_version": 1, "kind": "offline_policy_review",
            "findings": findings, "enforcement": False}


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "error: invalid review arguments\n")


def read_json(path):
    with path.open("rb") as stream:
        return load_config(stream.read(MAX_BYTES + 1))


def main():
    parser = SafeParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    diff = sub.add_parser("diff")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.add_argument("--stable-aliases", action="store_true", required=True,
                      help="Confirm aliases are stable, not snapshot-local pseudonyms.")
    policy = sub.add_parser("policy")
    policy.add_argument("snapshot", type=Path)
    policy.add_argument("rules", type=Path)
    policy.add_argument("--stable-aliases", action="store_true", required=True,
                        help="Confirm aliases are stable, not snapshot-local pseudonyms.")
    policy.add_argument("--fail-on", choices=("never", "deny", "non-allow"),
                        default="never")
    args = parser.parse_args()
    try:
        if args.operation == "diff":
            report = compare_snapshots(read_json(args.before), read_json(args.after))
            code = 0
        else:
            report = evaluate_policy(read_json(args.snapshot), read_json(args.rules))
            decisions = [f["decision"] for f in report["findings"]]
            code = 3 if (args.fail_on == "deny" and "deny" in decisions
                         or args.fail_on == "non-allow" and
                         any(d != "allow" for d in decisions)) else 0
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: invalid or unsupported review input\n")
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
