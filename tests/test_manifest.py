import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian_manifest import compare_manifests, normalize_manifest

ROOT = Path(__file__).resolve().parent.parent


def tool(name, **caps):
    return {"server_id": "demo", "tool_id": name, "capabilities": caps}


def manifest(*items):
    return {"schema_version": 1, "tools": list(items)}


class ManifestTests(unittest.TestCase):
    def test_changes_and_unknown(self):
        before = manifest(tool("a", read="declared"), tool("removed"))
        after = manifest(tool("added", network="declared"), tool("a", read="not_declared", write="declared"))
        report = compare_manifests(before, after)
        self.assertEqual(report["changed"], [{"server_id": "demo", "tool_id": "a",
            "changes": [{"capability": "read", "before": "declared", "after": "not_declared"},
                        {"capability": "write", "before": "unknown", "after": "declared"}]}])
        self.assertEqual(report["added"][0]["tool_id"], "added")
        self.assertEqual(report["added"][0]["capabilities"]["read"], "unknown")
        self.assertEqual(report["removed"][0]["tool_id"], "removed")
        self.assertEqual(report["trust"], "unverified_operator_declarations")
        self.assertFalse(report["enforcement"])
        before["tools"].reverse()
        after["tools"].reverse()
        self.assertEqual(compare_manifests(before, after), report)

    def test_reject_untrusted_fields_and_invalid_values(self):
        for bad in (manifest(tool("a"), tool("a")), manifest(tool("a", read=True)),
                    manifest(tool("a", unknown_field="synthetic-secret")),
                    manifest(dict(tool("a"), description="synthetic-secret")),
                    manifest(tool("bad identifier")), manifest(tool("a", read=[])),
                    {"schema_version": True, "tools": []}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_manifest(bad)

    def test_cli_sanitized_and_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = Path(directory) / "before.json", Path(directory) / "after.json"
            raw = json.dumps(manifest(tool("a")))
            before.write_text(raw, encoding="utf-8")
            after.write_text(raw, encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian_manifest", str(before), str(after)]
            good = subprocess.run(cmd + ["--sanitized-stable-ids"], cwd=ROOT,
                                  capture_output=True, text=True, timeout=5)
            self.assertEqual(good.returncode, 0)
            self.assertEqual(json.loads(good.stdout)["changed"], [])
            self.assertEqual(before.read_text(encoding="utf-8"), raw)
            missing = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(missing.returncode, 2)
            after.write_text(json.dumps(manifest(dict(tool("a"), description="synthetic-secret"))),
                             encoding="utf-8")
            bad = subprocess.run(cmd + ["--sanitized-stable-ids"], cwd=ROOT,
                                 capture_output=True, text=True, timeout=5)
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(bad.stdout, "")
            self.assertNotIn("synthetic-secret", bad.stderr)
