import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class DemoTests(unittest.TestCase):
    def test_reproducible_demo(self):
        def run():
            return subprocess.run([sys.executable, str(ROOT / "examples" / "demo_offline.py")],
                                  cwd=ROOT, capture_output=True, text=True, timeout=5)
        first, second = run(), run()
        self.assertEqual(first.returncode, 0)
        self.assertEqual(first.stderr, "")
        self.assertEqual(first.stdout, second.stdout)
        report = json.loads(first.stdout)
        self.assertEqual(report["diff"]["added"], [{"name": "new-remote", "transport": "remote"}])
        self.assertFalse(report["policy"]["enforcement"])
        self.assertNotIn("synthetic-secret", first.stdout)
        self.assertNotIn("example.invalid", first.stdout)
