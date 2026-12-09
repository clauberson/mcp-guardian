import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.artifact_integrity import build_manifest, validate_manifest, verify_manifest

ROOT = Path(__file__).resolve().parent.parent


class IntegrityTests(unittest.TestCase):
    def test_deterministic_and_exact_set(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "a.whl", Path(directory) / "b.bin"
            a.write_bytes(b"synthetic-a")
            b.write_bytes(b"synthetic-b")
            manifest = build_manifest([b, a])
            self.assertEqual(manifest, build_manifest([a, b]))
            self.assertTrue(verify_manifest(manifest, [a, b]))
            self.assertFalse(verify_manifest(manifest, [a]))
            b.write_bytes(b"synthetic-c")
            self.assertFalse(verify_manifest(manifest, [a, b]))
            self.assertNotIn(directory, json.dumps(manifest))

    def test_reject_bad_names_and_duplicate_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / "a.bin"
            a.write_bytes(b"fixture")
            with self.assertRaises(ValueError):
                build_manifest([a, a])
            data = build_manifest([a])
            for name in ("../a.bin", "a/b", "a\\b", ".hidden"):
                invalid = dict(data, artifacts=[dict(data["artifacts"][0], name=name)])
                with self.subTest(name=name), self.assertRaises(ValueError):
                    validate_manifest(invalid)
            data["artifacts"].append(dict(data["artifacts"][0], name="A.BIN"))
            with self.assertRaises(ValueError):
                validate_manifest(data)

    def test_cli_does_not_claim_authenticity(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact, manifest = Path(directory) / "demo.bin", Path(directory) / "manifest.json"
            artifact.write_bytes(b"synthetic")
            cmd = [sys.executable, str(ROOT / "scripts" / "artifact_integrity.py")]
            def run(*args):
                return subprocess.run(cmd + list(args), cwd=ROOT, text=True, capture_output=True, timeout=5)
            created = run("create", str(artifact))
            self.assertEqual(created.returncode, 0)
            manifest.write_text(created.stdout, encoding="utf-8")
            checked = run("verify", str(manifest), str(artifact))
            self.assertEqual(checked.returncode, 0)
            self.assertEqual(json.loads(checked.stdout), {"integrity_match": True, "authenticity_verified": False})
            artifact.write_bytes(b"modified")
            self.assertEqual(run("verify", str(manifest), str(artifact)).returncode, 3)
            manifest.write_text('{"synthetic-secret":true}', encoding="utf-8")
            invalid = run("verify", str(manifest), str(artifact))
            self.assertEqual(invalid.returncode, 2)
            self.assertNotIn("synthetic-secret", invalid.stderr)
