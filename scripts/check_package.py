"""Build and exercise a local wheel without downloading dependencies."""
import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*args, cwd):
    return subprocess.run(args, cwd=cwd, check=True,
                          capture_output=True, timeout=120, encoding="utf-8",
                          env=dict(os.environ, PYTHONIOENCODING="utf-8"))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        wheels = work / "wheels"
        run(sys.executable, "-m", "pip", "wheel", "--no-index",
            "--no-deps", "--no-build-isolation", "--wheel-dir", str(wheels),
            str(ROOT), cwd=work)
        artifacts = list(wheels.glob("mcp_guardian-*.whl"))
        if len(artifacts) != 1:
            raise RuntimeError("expected exactly one local wheel")
        environment = work / "venv"
        venv.EnvBuilder(with_pip=True).create(environment)
        bin_dir = environment / ("Scripts" if os.name == "nt" else "bin")
        python = bin_dir / ("python.exe" if os.name == "nt" else "python")
        executable = bin_dir / ("mcp-guardian.exe" if os.name == "nt" else "mcp-guardian")
        run(str(python), "-m", "pip", "install", "--no-index", "--no-deps",
            str(artifacts[0]), cwd=work)
        fixture = work / "config.json"
        fixture.write_text('{"mcpServers":{"demo":{"command":"synthetic"}}}', encoding="utf-8")
        output = run(str(executable), str(fixture), cwd=work)
        expected = {"schema_version": 1, "servers": [{"name": "demo", "transport": "stdio"}]}
        if json.loads(output.stdout) != expected or output.stderr:
            raise RuntimeError("unexpected installed CLI behavior")
        suffix = ".exe" if os.name == "nt" else ""
        snapshot = work / "snapshot.json"
        snapshot.write_text(output.stdout, encoding="utf-8")
        rules = work / "policy.json"
        rules.write_text(json.dumps({"schema_version": 1, "rules": [
            {"id": "demo", "effect": "allow", "match": {"name": "demo", "transport": "stdio"}}
        ]}), encoding="utf-8")
        review = str(bin_dir / ("mcp-guardian-review" + suffix))
        diff = run(review, "diff", str(snapshot), str(snapshot), "--stable-aliases", cwd=work)
        diff_report = json.loads(diff.stdout)
        if diff.stderr or any(diff_report[key] for key in ("added", "removed", "changed")):
            raise RuntimeError("unexpected installed diff behavior")
        policy = run(review, "policy", str(snapshot), str(rules), "--stable-aliases",
                     "--fail-on", "non-allow", cwd=work)
        report = json.loads(policy.stdout)
        if policy.stderr or report["enforcement"] or report["findings"][0]["decision"] != "allow":
            raise RuntimeError("unexpected installed policy behavior")
        manifest = work / "manifest.json"
        manifest.write_text(json.dumps({"schema_version": 1, "tools": [
            {"server_id": "demo", "tool_id": "fixture", "capabilities": {"read": "declared"}}
        ]}), encoding="utf-8")
        result = run(str(bin_dir / ("mcp-guardian-manifest" + suffix)), str(manifest),
                     str(manifest), "--sanitized-stable-ids", cwd=work)
        report = json.loads(result.stdout)
        if result.stderr or report["enforcement"] or report["changed"]:
            raise RuntimeError("unexpected installed manifest behavior")
        status = str(bin_dir / ("mcp-guardian-status" + suffix))
        for language, expected_lines in (
            ("en", ("Servers: 1", "Local (stdio): 1", "Active protection: not assessed")),
            ("pt-BR", ("Servidores: 1", "Local (stdio): 1", "Proteção ativa: não avaliada")),
        ):
            result = run(status, str(snapshot), "--language", language, cwd=work)
            if result.stderr or not all(line in result.stdout.splitlines() for line in expected_lines):
                raise RuntimeError("unexpected installed status behavior")
        print("Local wheel installation and all CLI smoke tests passed.")


if __name__ == "__main__":
    main()
