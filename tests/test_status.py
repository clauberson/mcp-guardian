import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian_status import render, summarize

ROOT = Path(__file__).resolve().parent.parent


class StatusTests(unittest.TestCase):
    def test_counts_and_bilingual_static_output(self):
        data = {"schema_version": 1, "servers": [
            {"name": "synthetic-secret", "transport": "stdio"},
            {"name": "\x1b[31m", "transport": "remote"},
            {"name": "uncertain", "transport": "unknown"}]}
        counts = summarize(data)
        self.assertEqual(counts, {"stdio": 1, "remote": 1, "unknown": 1})
        for language in ("en", "pt-BR"):
            result = render(counts, language)
            self.assertNotIn("synthetic-secret", result)
            self.assertNotIn("\x1b", result)
        self.assertIn("Active protection: not assessed", render(counts))
        self.assertIn("Proteção ativa: não avaliada", render(counts, "pt-BR"))

    def test_invalid_snapshot(self):
        with self.assertRaises(ValueError):
            summarize({"schema_version": 2, "servers": []})

    def test_cli_read_only_and_sanitized_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            raw = json.dumps({"schema_version": 1, "servers": []})
            path.write_text(raw, encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian_status", str(path)]
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            result = subprocess.run(cmd + ["--language", "pt-BR"], cwd=ROOT,
                                    capture_output=True, encoding="utf-8", env=env, timeout=5)
            self.assertEqual(result.returncode, 0)
            self.assertIn("Servidores: 0", result.stdout)
            self.assertEqual(path.read_text(encoding="utf-8"), raw)
            path.write_text('{"synthetic-secret":true}', encoding="utf-8")
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("synthetic-secret", result.stderr)
