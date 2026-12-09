import json
import unittest
from pathlib import Path

from scripts.cargo_sbom import build_inventory

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
FIXTURE = f'''version = 4
[[package]]
name = "guardian-core"
version = "0.1.0"
[[package]]
name = "guardian-wire"
version = "0.1.0"
dependencies = ["guardian-core", "demo"]
[[package]]
name = "demo"
version = "1.2.3"
source = "{REGISTRY}"
checksum = "{'a' * 64}"
'''


class CargoInventoryTests(unittest.TestCase):
    def test_graph_and_deterministic_output(self):
        report = build_inventory(FIXTURE.encode())
        self.assertEqual(report, build_inventory(FIXTURE.encode()))
        self.assertEqual(report["bomFormat"], "CycloneDX")
        self.assertEqual(report["specVersion"], "1.6")
        graph = {item["ref"]: item["dependsOn"] for item in report["dependencies"]}
        self.assertEqual(graph["workspace:guardian-wire@0.1.0"],
                         ["pkg:cargo/demo@1.2.3", "workspace:guardian-core@0.1.0"])
        self.assertEqual(graph["pkg:cargo/demo@1.2.3"], [])
        components = {item["bom-ref"]: item for item in report["components"]}
        self.assertEqual(components["pkg:cargo/demo@1.2.3"]["properties"],
                         [{"name": "guardian:cargo-lock-checksum", "value": "a" * 64}])
        self.assertNotIn(REGISTRY, json.dumps(report))
        self.assertNotIn("hashes", components["pkg:cargo/demo@1.2.3"])

    def test_unsupported_sources_and_unresolved_or_ambiguous_dependencies(self):
        for raw in (
            FIXTURE.replace(REGISTRY, "git+https://example.invalid/synthetic-secret"),
            FIXTURE.replace("demo\"]", "missing\"]"),
            FIXTURE.replace("a" * 64, "invalid"),
            FIXTURE.replace("version = 4", "version = 3"),
            FIXTURE + FIXTURE[FIXTURE.index('[[package]]\nname = "demo"'):].replace("1.2.3", "1.2.4"),
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                build_inventory(raw.encode())

    def test_real_lock_inventory_has_closed_reference_graph(self):
        report = build_inventory((ROOT / "Cargo.lock").read_bytes())
        refs = {c["bom-ref"] for c in report["components"]} | {report["metadata"]["component"]["bom-ref"]}
        self.assertEqual({d["ref"] for d in report["dependencies"]}, refs)
        for item in report["dependencies"]:
            self.assertLessEqual(set(item["dependsOn"]), refs)
