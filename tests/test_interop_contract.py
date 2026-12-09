import json
import unittest
from pathlib import Path

from integrations.event_contract import SOURCE_KINDS, summarize_fixture, validate_event

ROOT = Path(__file__).resolve().parent.parent


def event(source="mcp-guardian"):
    return {"schema_version": 1, "event_id": "a" * 32, "correlation_id": "b" * 32,
            "source": source, "kind": SOURCE_KINDS[source], "finding": "deny"}


class InteropTests(unittest.TestCase):
    def test_all_sources_are_unverified_observations(self):
        for source in SOURCE_KINDS:
            item = event(source)
            for finding in ("allow", "deny", "unknown", "degraded"):
                item["finding"] = finding
                result = summarize_fixture(item)
                self.assertEqual(result["observation"], item)
                self.assertFalse(result["source_authenticated"])
                self.assertFalse(result["authorization_granted"])
                self.assertIsNot(result["observation"], item)

    def test_reject_extra_fields_and_malformed_observations(self):
        for invalid in (dict(event(), payload="synthetic-secret"),
                        dict(event(), source=[]), dict(event(), source="noetra"),
                        dict(event(), finding=[]), dict(event(), finding="execute"),
                        dict(event(), schema_version=True), dict(event(), event_id="a" * 31),
                        dict(event(), correlation_id="synthetic-secret"), {}):
            with self.assertRaisesRegex(ValueError, "^invalid interoperability observation$"):
                validate_event(invalid)

    def test_schema_field_contract(self):
        schema = json.loads((ROOT / "schemas" / "interop-event-v1.json").read_text(encoding="utf-8"))
        self.assertEqual(set(schema["required"]), set(event()))
        self.assertEqual(set(schema["properties"]["source"]["enum"]), set(SOURCE_KINDS))
        self.assertFalse(schema["additionalProperties"])
