import hashlib
import json
import unittest

from lab.stdio_baseline import run_baseline


class StdioBaselineTests(unittest.TestCase):
    def test_fixed_local_stdio_roundtrip(self):
        report = run_baseline()
        evidence = report["evidence"]
        self.assertTrue(all(evidence["checks"].values()))
        self.assertFalse(evidence["vm_executed"])
        self.assertFalse(evidence["guardian_mediated"])
        self.assertFalse(evidence["runtime_protection_validated"])
        raw = json.dumps(evidence, sort_keys=True, ensure_ascii=True).encode("utf-8")
        self.assertEqual(report["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(run_baseline(), report)
