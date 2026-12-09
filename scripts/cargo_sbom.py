"""Offline CycloneDX-shaped source dependency inventory from explicit Cargo.lock v4."""
import json
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mcp_guardian import MAX_BYTES, SafeArgumentParser

NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?")
CHECKSUM = re.compile(r"[0-9a-f]{64}")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCAL = {"guardian-core", "guardian-wire"}
MAX_PACKAGES = 1024


def invalid():
    raise ValueError("invalid or unsupported Cargo lock inventory")


def build_inventory(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        invalid()
    lock = tomllib.loads(raw.decode("utf-8"))
    if type(lock.get("version")) is not int or lock["version"] != 4:
        invalid()
    packages = lock.get("package")
    if not isinstance(packages, list) or not 1 <= len(packages) <= MAX_PACKAGES:
        invalid()
    records = {}
    names = {}
    components = []
    for package in packages:
        if not isinstance(package, dict):
            invalid()
        name, version, source = (package.get(k) for k in ("name", "version", "source"))
        if (not isinstance(name, str) or not NAME.fullmatch(name)
                or not isinstance(version, str) or len(version) > 128 or not VERSION.fullmatch(version)):
            invalid()
        checksum = package.get("checksum")
        if source is None and name in LOCAL and checksum is None:
            ref = f"workspace:{name}@{version}"
            component = {"type": "library", "name": name, "version": version, "bom-ref": ref}
        elif source == REGISTRY and isinstance(checksum, str) and CHECKSUM.fullmatch(checksum):
            ref = f"pkg:cargo/{name}@{quote(version, safe='.-')}"
            component = {"type": "library", "name": name, "version": version,
                         "bom-ref": ref, "purl": ref,
                         "properties": [{"name": "guardian:cargo-lock-checksum", "value": checksum}]}
        else:
            invalid()
        key = (name, version, source)
        if key in records or any(c["bom-ref"] == ref for c in components):
            invalid()
        dependencies = package.get("dependencies", [])
        if not isinstance(dependencies, list) or len(dependencies) > MAX_PACKAGES:
            invalid()
        records[key] = (ref, dependencies)
        names.setdefault(name, []).append(key)
        components.append(component)

    def resolve(dep):
        if not isinstance(dep, str) or len(dep) > 512:
            invalid()
        fields = dep.split(" ")
        if len(fields) not in (1, 2, 3) or not NAME.fullmatch(fields[0]):
            invalid()
        candidates = names.get(fields[0], [])
        if len(fields) >= 2:
            candidates = [k for k in candidates if k[1] == fields[1]]
        if len(fields) == 3:
            if fields[2] != f"({REGISTRY})":
                invalid()
            candidates = [k for k in candidates if k[2] == REGISTRY]
        if len(candidates) != 1:
            invalid()
        return records[candidates[0]][0]

    root = "guardian:rust-source-workspace"
    local_refs = sorted(ref for (name, version, source), (ref, _) in records.items() if source is None)
    if {key[0] for key in records if key[2] is None} != LOCAL:
        invalid()
    graph = [{"ref": root, "dependsOn": local_refs}]
    for ref, deps in records.values():
        targets = [resolve(dep) for dep in deps]
        if ref in targets or len(set(targets)) != len(targets):
            invalid()
        graph.append({"ref": ref, "dependsOn": sorted(targets)})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "MCP Guardian Rust source workspace",
                                       "bom-ref": root},
                         "properties": [{"name": "guardian:scope", "value": "cargo-lock-source-inventory"}]},
            "components": sorted(components, key=lambda c: c["bom-ref"]),
            "dependencies": sorted(graph, key=lambda d: d["ref"])}


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("lockfile", type=Path)
    args = parser.parse_args()
    try:
        with args.lockfile.open("rb") as stream:
            report = build_inventory(stream.read(MAX_BYTES + 1))
    except (OSError, ValueError, UnicodeError, RecursionError):
        parser.exit(2, "error: invalid or unsupported Cargo lock inventory\n")
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
