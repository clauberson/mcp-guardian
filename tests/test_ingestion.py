import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian import MAX_BYTES, MAX_DEPTH, inventory, load_config

ROOT = Path(__file__).resolve().parent.parent


class IngestionTests(unittest.TestCase):
    def test_reject_duplicate_keys(self):
        for raw in (b'{"mcpServers":{},"mcpServers":{}}',
                    b'{"mcpServers":{"a":{"env":{"TOKEN":"x","TOKEN":"y"}}}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                load_config(raw)

    def test_reject_nonstandard_constants(self):
        for value in (b'NaN', b'Infinity', b'-Infinity'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                load_config(b'{"mcpServers":{},"ignored":' + value + b'}')

    def test_depth_and_size_limits(self):
        self.assertEqual(load_config(b'[' * (MAX_DEPTH - 1) + b'0' +
                                     b']' * (MAX_DEPTH - 1)),
                         self._nested(MAX_DEPTH - 1))
        for raw in (b'[' * MAX_DEPTH + b'0' + b']' * MAX_DEPTH,
                    b'[' * 2000 + b'0' + b']' * 2000,
                    b' ' * (MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                load_config(raw)

    @staticmethod
    def _nested(levels):
        result = 0
        for _ in range(levels):
            result = [result]
        return result

    def test_ambiguous_empty_and_invalid_transport(self):
        declarations = {
            "both": {"command": "synthetic", "url": "synthetic"},
            "empty": {"command": " "},
            "invalid": {"url": 123},
            "remote": {"url": "https://example.invalid"},
            "stdio": {"command": "synthetic"},
        }
        result = inventory({"mcpServers": declarations})
        self.assertEqual(result, {"schema_version": 1, "servers": [
            {"name": "both", "transport": "unknown"},
            {"name": "empty", "transport": "unknown"},
            {"name": "invalid", "transport": "unknown"},
            {"name": "remote", "transport": "remote"},
            {"name": "stdio", "transport": "stdio"},
        ]})
        self.assertNotIn("synthetic", json.dumps(result))

    def test_cli_sanitized_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            for raw in (b'{"mcpServers":{"synthetic-secret":{},'
                        b'"synthetic-secret":{}}}',
                        b'[' * 2000 + b'0' + b']' * 2000):
                path.write_bytes(raw)
                result = subprocess.run(
                    [sys.executable, "-m", "mcp_guardian", str(path)],
                    cwd=ROOT, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr,
                                 "error: unreadable or invalid configuration\n")
