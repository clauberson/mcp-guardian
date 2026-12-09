"""Run a fixed local synthetic stdio fixture; no Guardian mediation."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

FIXTURE = Path(__file__).resolve().with_name("stdio_fixture_server.py")

MESSAGES = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "synthetic-client", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
     "params": {"name": "fixture", "arguments": {}}},
]


def run_baseline():
    payload = "".join(json.dumps(m, sort_keys=True) + "\n" for m in MESSAGES)
    # Fixed repository-owned script only, no user command, shell, external endpoint or credentials.
    result = subprocess.run([sys.executable, "-I", str(FIXTURE)], input=payload,
                            encoding="utf-8", capture_output=True, timeout=5,
                            cwd=FIXTURE.parent)
    responses = [json.loads(line) for line in result.stdout.splitlines()]
    checks = {
        "fixture_exit": result.returncode == 0 and not result.stderr,
        "correlation": [r.get("id") for r in responses] == [1, 2, 3],
        "initialization": len(responses) == 3 and responses[0]["result"]["protocolVersion"] == "2025-06-18",
        "listing": len(responses) == 3 and responses[1]["result"]["tools"][0]["name"] == "fixture",
        "call": len(responses) == 3 and responses[2]["result"]["content"] == [
            {"type": "text", "text": "synthetic-result"}],
    }
    evidence = {"schema_version": 1, "scope": "fixed_local_stdio_baseline",
                "vm_executed": False, "guardian_mediated": False,
                "runtime_protection_validated": False, "checks": checks}
    encoded = json.dumps(evidence, sort_keys=True, ensure_ascii=True).encode("utf-8")
    return {"evidence": evidence, "sha256": hashlib.sha256(encoded).hexdigest()}


if __name__ == "__main__":
    report = run_baseline()
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if all(report["evidence"]["checks"].values()) else 1)
