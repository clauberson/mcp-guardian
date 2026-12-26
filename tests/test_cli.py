import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian import MAX_BYTES

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "mcp_guardian.py"


class CliIntegrationTests(unittest.TestCase):
    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_success_deterministic_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            marker = Path(tmpdir) / "executed.txt"
            config_path = Path(tmpdir) / "mcp.json"
            payload = {
                "mcpServers": {
                    "zeta": {"url": "http://127.0.0.1:9/unreachable"},
                    "alpha": {
                        "command": f"touch {marker}",
                        "env": {"API_KEY": "synthetic-secret"},
                    },
                }
            }
            config_path.write_text(json.dumps(payload), encoding="utf-8")

            first = self._run_cli(str(config_path))
            second = self._run_cli(str(config_path))

            self.assertEqual(first.returncode, 0)
            self.assertEqual(first.stdout, second.stdout)
            self.assertFalse(marker.exists())
            self.assertNotIn("synthetic-secret", first.stdout)

            report = json.loads(first.stdout)
            self.assertEqual(
                report,
                {
                    "schema_version": 1,
                    "servers": [
                        {"name": "alpha", "transport": "stdio"},
                        {"name": "zeta", "transport": "remote"},
                    ],
                },
            )

    def test_cli_invalid_inputs_return_exit_code_2(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing.json"
            res_missing = self._run_cli(str(missing))
            self.assertEqual(res_missing.returncode, 2)
            self.assertIn("error:", res_missing.stderr)

            bad_json = Path(tmpdir) / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            res_bad_json = self._run_cli(str(bad_json))
            self.assertEqual(res_bad_json.returncode, 2)

            bad_shape = Path(tmpdir) / "bad_shape.json"
            bad_shape.write_text('{"mcpServers": []}', encoding="utf-8")
            res_bad_shape = self._run_cli(str(bad_shape))
            self.assertEqual(res_bad_shape.returncode, 2)

            oversized = Path(tmpdir) / "oversized.json"
            oversized.write_bytes(b"{" + b" " * MAX_BYTES + b"}")
            res_oversized = self._run_cli(str(oversized))
            self.assertEqual(res_oversized.returncode, 2)
