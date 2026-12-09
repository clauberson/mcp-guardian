import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class LabBaselineTests(unittest.TestCase):
    def test_baseline_evidence(self):
        result = subprocess.run([sys.executable, str(ROOT / "lab" / "offline_baseline.py")],
                                cwd=ROOT, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        evidence = report["evidence"]
        self.assertTrue(all(evidence["checks"].values()))
        self.assertFalse(evidence["vm_executed"])
        self.assertFalse(evidence["runtime_protection_validated"])
        raw = json.dumps(evidence, sort_keys=True, ensure_ascii=True).encode("utf-8")
        self.assertEqual(report["sha256"], hashlib.sha256(raw).hexdigest())
