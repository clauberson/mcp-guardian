"""Small reproducible offline baseline; not a VM or runtime security test."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import inventory, load_config
from mcp_guardian_review import compare_snapshots, evaluate_policy


def run():
    try:
        load_config(b'{"mcpServers":{},"mcpServers":{}}')
    except ValueError:
        duplicate_rejected = True
    else:
        duplicate_rejected = False
    before = inventory({"mcpServers": {"demo": {"command": "synthetic-command"}}})
    after = inventory({"mcpServers": {
        "demo": {"url": "https://example.invalid", "env": {"TOKEN": "synthetic-secret"}}
    }})
    report = json.dumps(after, sort_keys=True)
    diff = compare_snapshots(before, after)
    review = evaluate_policy(after, {"schema_version": 1, "rules": [
        {"id": "deny-remote", "effect": "deny", "match": {"transport": "remote"}}
    ]})
    checks = {
        "L01_duplicate_json": duplicate_rejected,
        "L02_synthetic_fields_omitted": all(s not in report for s in
            ("synthetic-secret", "example.invalid", "synthetic-command")),
        "L03_offline_decision": diff["changed"] == [
            {"name": "demo", "before": "stdio", "after": "remote"}]
            and review["findings"][0]["decision"] == "deny"
            and review["enforcement"] is False,
    }
    evidence = {"schema_version": 1, "scope": "offline_baseline_only",
                "vm_executed": False, "runtime_protection_validated": False,
                "checks": checks}
    raw = json.dumps(evidence, sort_keys=True, ensure_ascii=True).encode("utf-8")
    return {"evidence": evidence, "sha256": hashlib.sha256(raw).hexdigest()}


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2))
    raise SystemExit(0 if all(report["evidence"]["checks"].values()) else 1)
