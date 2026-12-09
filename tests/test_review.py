import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian_review import MAX_ENTRIES, MAX_IDENTIFIER, compare_snapshots, evaluate_policy

ROOT = Path(__file__).resolve().parent.parent


def snapshot(*pairs):
    return {"schema_version": 1, "servers": [
        {"name": name, "transport": transport} for name, transport in pairs]}


def policy(*rules):
    return {"schema_version": 1, "rules": list(rules)}


class ReviewTests(unittest.TestCase):
    def test_diff_golden(self):
        before = snapshot(("removed", "stdio"), ("changed", "unknown"), ("same", "stdio"))
        after = snapshot(("same", "stdio"), ("new", "remote"), ("changed", "stdio"))
        expected = {"schema_version": 1, "kind": "inventory_diff",
                    "added": [{"name": "new", "transport": "remote"}],
                    "removed": [{"name": "removed", "transport": "stdio"}],
                    "changed": [{"name": "changed", "before": "unknown", "after": "stdio"}],
                    "unknown_before": ["changed"], "unknown_after": [],
                    "capability_evidence": "unavailable"}
        self.assertEqual(compare_snapshots(before, after), expected)
        after["servers"].reverse()
        self.assertEqual(compare_snapshots(before, after), expected)

    def test_invalid_snapshots(self):
        for bad in ({}, {"schema_version": True, "servers": []},
                    snapshot(("a", "stdio"), ("a", "remote")),
                    snapshot(("a", [])), snapshot(("a", "unsupported")),
                    {"schema_version": 1, "servers": [{"name": "a", "transport": "stdio",
                                                       "secret": "synthetic"}]}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                compare_snapshots(bad, snapshot())

    def test_policy_deny_precedence_and_unknown(self):
        rules = policy({"id": "allow-stdio", "effect": "allow", "match": {"transport": "stdio"}},
                       {"id": "deny-a", "effect": "deny", "match": {"name": "a"}},
                       {"id": "allow-unknown", "effect": "allow", "match": {"name": "c"}})
        result = evaluate_policy(snapshot(("d", "remote"), ("c", "unknown"),
                                          ("b", "stdio"), ("a", "stdio")), rules)
        self.assertFalse(result["enforcement"])
        self.assertEqual([f["decision"] for f in result["findings"]],
                         ["deny", "allow", "unknown", "unknown"])
        self.assertEqual(result["findings"][0]["deny_rule_ids"], ["deny-a"])
        self.assertEqual(result["findings"][0]["allow_rule_ids"], ["allow-stdio"])
        rules["rules"].reverse()
        self.assertEqual(result, evaluate_policy(snapshot(("a", "stdio"), ("b", "stdio"),
                                          ("c", "unknown"), ("d", "remote")), rules))

    def test_invalid_policy(self):
        valid = {"id": "a", "effect": "allow", "match": {"name": "a"}}
        for bad in (policy(valid, valid), policy(dict(valid, match={})),
                    policy(dict(valid, match={"unsupported": "secret"})),
                    policy(dict(valid, effect="unsupported")),
                    policy(dict(valid, unexpected=True))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                evaluate_policy(snapshot(("a", "stdio")), bad)

    def test_resource_bounds(self):
        with self.assertRaises(ValueError):
            compare_snapshots(snapshot(*((str(i), "stdio") for i in range(MAX_ENTRIES + 1))), snapshot())
        with self.assertRaises(ValueError):
            compare_snapshots(snapshot(("x" * (MAX_IDENTIFIER + 1), "stdio")), snapshot())
        with self.assertRaises(ValueError):
            evaluate_policy(snapshot(), policy(*({"id": str(i), "effect": "deny", "match": {"transport": "stdio"}} for i in range(MAX_ENTRIES + 1))))

    def test_cli_exit_codes_and_immutable_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            snap, rules = Path(directory) / "snapshot.json", Path(directory) / "rules.json"
            original = json.dumps(snapshot(("a", "unknown")))
            snap.write_text(original, encoding="utf-8")
            rules.write_text(json.dumps(policy()), encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian_review"]
            def run(*args):
                return subprocess.run(cmd + list(args), cwd=ROOT, capture_output=True,
                                      text=True, timeout=5)
            self.assertEqual(run("policy", str(snap), str(rules), "--stable-aliases").returncode, 0)
            self.assertEqual(run("policy", str(snap), str(rules)).returncode, 2)
            self.assertEqual(run("policy", str(snap), str(rules), "--stable-aliases",
                                 "--fail-on", "non-allow").returncode, 3)
            self.assertEqual(run("diff", str(snap), str(snap)).returncode, 2)
            self.assertEqual(run("diff", str(snap), str(snap), "--stable-aliases").returncode, 0)
            self.assertEqual(snap.read_text(encoding="utf-8"), original)
            rules.write_text('{"synthetic-secret":true}', encoding="utf-8")
            failed = run("policy", str(snap), str(rules), "--stable-aliases")
            self.assertEqual(failed.returncode, 2)
            self.assertEqual(failed.stdout, "")
            self.assertNotIn("synthetic-secret", failed.stderr)
