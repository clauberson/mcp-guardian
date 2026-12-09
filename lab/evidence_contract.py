"""Validate sanitized VM evidence metadata, not VM execution or authenticity."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mcp_guardian import MAX_BYTES, SafeArgumentParser, load_config

SCENARIOS = frozenset(f"L{i:02d}" for i in range(1, 13))
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _fields(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("invalid evidence fields")


def _timestamp(value):
    if not _matches(UTC, value):
        raise ValueError("invalid UTC timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def summarize(data, expected_commit):
    """Reject ambiguous/incomplete metadata; return counts, not security claims."""
    _fields(data, ("schema_version", "candidate", "environment", "scenarios"))
    if (type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not _matches(COMMIT, expected_commit)
            or data["candidate"] != expected_commit):
        raise ValueError("invalid candidate or version")
    env = data["environment"]
    _fields(env, ("hypervisor", "client_guest", "candidate_guest", "snapshot",
                  "isolation_sha256"))
    if (not all(_matches(LABEL, env[k]) for k in
                ("hypervisor", "client_guest", "candidate_guest", "snapshot"))
            or not _matches(SHA, env["isolation_sha256"])):
        raise ValueError("invalid environment metadata")
    entries = data["scenarios"]
    if not isinstance(entries, list) or len(entries) != len(SCENARIOS):
        raise ValueError("expected complete scenario matrix")
    seen = set()
    counts = {"pass": 0, "fail": 0, "not_run": 0}
    for entry in entries:
        _fields(entry, ("id", "status", "started_utc", "ended_utc",
                        "baseline_sha256", "candidate_sha256", "witness_sha256"))
        sid, status = entry["id"], entry["status"]
        if (not isinstance(sid, str) or sid not in SCENARIOS or sid in seen
                or not isinstance(status, str) or status not in counts):
            raise ValueError("invalid scenario or status")
        seen.add(sid)
        timestamps = ("started_utc", "ended_utc")
        digests = ("baseline_sha256", "candidate_sha256", "witness_sha256")
        if status == "not_run":
            if any(entry[k] is not None for k in timestamps + digests):
                raise ValueError("unexecuted scenario contains execution evidence")
        else:
            if _timestamp(entry["started_utc"]) > _timestamp(entry["ended_utc"]):
                raise ValueError("reversed evidence timestamps")
            if not all(_matches(SHA, entry[k]) for k in digests):
                raise ValueError("missing artifact digest")
        counts[status] += 1
    return {"schema_version": 1, "metadata_valid": True, "counts": counts,
            "all_scenarios_reported_pass": counts["pass"] == len(SCENARIOS),
            "artifact_contents_verified": False, "vm_execution_verified": False,
            "human_acceptance_verified": False, "runtime_protection_validated": False}


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    try:
        with args.manifest.open("rb") as stream:
            result = summarize(load_config(stream.read(MAX_BYTES + 1)), args.expected_commit)
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: invalid or unreadable lab evidence metadata\n")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["all_scenarios_reported_pass"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
