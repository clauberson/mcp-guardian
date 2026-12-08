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
    return subprocess.run(args, cwd=cwd, check=True, text=True,
                          capture_output=True, timeout=120)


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
        print("Local wheel installation and CLI smoke test passed.")


if __name__ == "__main__":
    main()
