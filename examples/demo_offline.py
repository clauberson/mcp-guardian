"""Deterministic offline demonstration using synthetic inputs only."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import inventory, load_config
from mcp_guardian_review import compare_snapshots, evaluate_policy


def run_demo():
    before = inventory({"mcpServers": {"demo": {"command": "synthetic-command"}}})
    after = inventory({"mcpServers": {
        "demo": {"command": "synthetic-command", "env": {"TOKEN": "synthetic-secret"}},
        "new-remote": {"url": "https://example.invalid"},
    }})
    policy = load_config((ROOT / "examples" / "review-policy.json").read_bytes())
    diff = compare_snapshots(before, after)
    findings = evaluate_policy(after, policy)
    assert diff["added"] == [{"name": "new-remote", "transport": "remote"}]
    assert [item["decision"] for item in findings["findings"]] == ["allow", "deny"]
    assert findings["enforcement"] is False
    result = {"inventory": after, "diff": diff, "policy": findings}
    encoded = json.dumps(result, ensure_ascii=True, sort_keys=True)
    assert "synthetic-secret" not in encoded
    assert "synthetic-command" not in encoded
    assert "example.invalid" not in encoded
    return result


if __name__ == "__main__":
    print(json.dumps(run_demo(), ensure_ascii=True, sort_keys=True, indent=2))
