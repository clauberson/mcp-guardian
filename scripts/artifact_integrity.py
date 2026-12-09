"""Offline SHA-256 integrity manifest for explicit local artifacts; not signatures."""
import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import MAX_BYTES, SafeArgumentParser, load_config

MAX_ARTIFACTS = 32
MAX_ARTIFACT_BYTES = 2 * 1024**3
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
SHA = re.compile(r"[a-f0-9]{64}")


def fingerprint(path):
    if not SAFE_NAME.fullmatch(path.name) or path.is_symlink():
        raise ValueError("invalid artifact")
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_ARTIFACT_BYTES:
        raise ValueError("unsupported artifact")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_ARTIFACT_BYTES:
                raise ValueError("artifact too large")
            digest.update(chunk)
    after = path.stat()
    if size != before.st_size or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError("artifact changed")
    return {"name": path.name, "size": size, "sha256": digest.hexdigest()}


def build_manifest(paths):
    if not 1 <= len(paths) <= MAX_ARTIFACTS:
        raise ValueError("invalid artifact count")
    entries = []
    names = set()
    for path in paths:
        if path.name.casefold() in names:
            raise ValueError("duplicate artifact name")
        names.add(path.name.casefold())
        entries.append(fingerprint(path))
    return {"schema_version": 1, "kind": "artifact_integrity", "artifacts": sorted(entries, key=lambda a: a["name"])}


def validate_manifest(data):
    if (not isinstance(data, dict) or set(data) != {"schema_version", "kind", "artifacts"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or data["kind"] != "artifact_integrity" or not isinstance(data["artifacts"], list)
            or not 1 <= len(data["artifacts"]) <= MAX_ARTIFACTS):
        raise ValueError("invalid manifest")
    names = set()
    for item in data["artifacts"]:
        if (not isinstance(item, dict) or set(item) != {"name", "size", "sha256"}
                or not isinstance(item["name"], str) or not SAFE_NAME.fullmatch(item["name"])
                or type(item["size"]) is not int or not 0 <= item["size"] <= MAX_ARTIFACT_BYTES
                or not isinstance(item["sha256"], str) or not SHA.fullmatch(item["sha256"])
                or item["name"].casefold() in names):
            raise ValueError("invalid manifest entry")
        names.add(item["name"].casefold())
    return sorted(data["artifacts"], key=lambda a: a["name"])


def verify_manifest(data, paths):
    expected = validate_manifest(data)
    actual = build_manifest(paths)["artifacts"]
    return expected == actual


def main():
    parser = SafeArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("artifacts", type=Path, nargs="+")
    verify = commands.add_parser("verify")
    verify.add_argument("manifest", type=Path)
    verify.add_argument("artifacts", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        if args.command == "create":
            result = build_manifest(args.artifacts)
            print(json.dumps(result, sort_keys=True, ensure_ascii=True))
            return 0
        with args.manifest.open("rb") as stream:
            data = load_config(stream.read(MAX_BYTES + 1))
        matches = verify_manifest(data, args.artifacts)
        print(json.dumps({"integrity_match": matches, "authenticity_verified": False}, sort_keys=True))
        return 0 if matches else 3
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: invalid or unreadable integrity input\n")


if __name__ == "__main__":
    raise SystemExit(main())
