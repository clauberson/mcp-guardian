import contextlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mcp_guardian

ROOT = Path(__file__).resolve().parent.parent


class OfflineContractTests(unittest.TestCase):
    def test_schema_contract_and_no_execution_or_network(self):
        config = {"mcpServers": {
            "z": {"url": "https://example.invalid", "headers": {"Authorization": "synthetic-secret"}},
            "a": {"command": sys.executable, "args": ["-c", "print('synthetic')"],
                  "env": {"TOKEN": "synthetic-secret"}}
        }}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            reports = []
            with patch("sys.argv", ["mcp-guardian", str(path)]), \
                    patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected process")) as launch, \
                    patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")) as sock, \
                    patch("os.system", side_effect=AssertionError("unexpected command")) as system:
                for _ in range(2):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        self.assertEqual(mcp_guardian.main(), 0)
                    self.assertEqual(err.getvalue(), "")
                    reports.append(out.getvalue())
                launch.assert_not_called()
                sock.assert_not_called()
                system.assert_not_called()
            self.assertEqual(reports[0], reports[1])
            result = json.loads(reports[0])
            schema = json.loads((ROOT / "schemas" / "inventory-v1.json").read_text(encoding="utf-8"))
            self.assertEqual(set(result), set(schema["required"]))
            self.assertEqual(result["schema_version"], schema["properties"]["schema_version"]["const"])
            self.assertEqual(result["servers"], [{"name": "a", "transport": "stdio"},
                                                 {"name": "z", "transport": "remote"}])
            for entry in result["servers"]:
                spec = schema["properties"]["servers"]["items"]
                self.assertEqual(set(entry), set(spec["required"]))
                self.assertIn(entry["transport"], spec["properties"]["transport"]["enum"])
            self.assertNotIn("synthetic", reports[0])
            self.assertNotIn("example.invalid", reports[0])

    def test_cli_invalid_input_and_help(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_text('{"mcpServers": {"synthetic-secret": null}}', encoding="utf-8")
            for args, code in [([str(path)], 2), (["--format", "synthetic-secret", str(path)], 2),
                               (["--help"], 0)]:
                with patch("sys.argv", ["mcp-guardian"] + args), \
                        contextlib.redirect_stdout(io.StringIO()) as out, \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as exc:
                        mcp_guardian.main()
                    self.assertEqual(exc.exception.code, code)
                    self.assertNotIn("synthetic-secret", out.getvalue() + err.getvalue())
                    if code == 2:
                        self.assertEqual(out.getvalue(), "")
