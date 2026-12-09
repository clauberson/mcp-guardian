import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian import inventory

ROOT = Path(__file__).resolve().parent.parent


class FormatPrivacyTests(unittest.TestCase):
    def test_equivalent_formats(self):
        legacy = {"mcpServers": {"a": {"command": "example"}, "b": {"url": "https://example.invalid"}}}
        editor = {"servers": {"a": {"type": "stdio", "command": "example"},
                              "b": {"type": "http", "url": "https://example.invalid"}}}
        self.assertEqual(inventory(legacy), inventory(editor, config_format="vscode"))

    def test_format_selection_and_invalid_shape(self):
        for data, fmt in (({"servers": {}}, "mcpservers"),
                          ({"mcpServers": {}}, "vscode"),
                          ({"servers": []}, "vscode"),
                          ({"servers": {"a": None}}, "vscode"),
                          ({}, "unknown")):
            with self.subTest(fmt=fmt), self.assertRaises(ValueError):
                inventory(data, config_format=fmt)

    def test_conflicting_type_is_unknown(self):
        data = {"servers": {"a": {"type": "http", "command": "example"},
                            "b": {"type": "other", "url": "https://example.invalid"},
                            "c": {"type": [], "url": "https://example.invalid"},
                            "d": {"type": "sse", "url": "https://example.invalid"}}}
        self.assertEqual([s["transport"] for s in inventory(data, config_format="vscode")["servers"]],
                         ["unknown", "unknown", "unknown", "remote"])

    def test_redaction_deterministic_and_no_secret_values(self):
        data = {"mcpServers": {"z-secret-alias": {"url": "secret-url"},
                               "a-secret-alias": {"command": "secret-command", "args": ["secret-arg"],
                                                  "env": {"SECRET_KEY": "secret-token"}}}}
        report = inventory(data, redact_aliases=True)
        self.assertEqual(report, {"schema_version": 1, "servers": [
            {"name": "server-00000001", "transport": "stdio"},
            {"name": "server-00000002", "transport": "remote"}]})
        self.assertNotIn("secret", json.dumps(report).lower())
        self.assertEqual(inventory(data, redact_aliases=True), report)
        self.assertEqual(inventory(data)["servers"][0]["name"], "a-secret-alias")

    def test_cli_redaction_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text('{"servers":{"secret-alias":{"type":"stdio","command":"secret-value"}}}', encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian"]
            result = subprocess.run(cmd + ["--format", "vscode", "--redact-aliases", str(path)],
                                    cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0)
            self.assertNotIn("secret", result.stdout)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout)["servers"][0]["name"], "server-00000001")
            result = subprocess.run(cmd + ["--format", "secret-value", str(path)],
                                    cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "error: invalid CLI arguments\n")
