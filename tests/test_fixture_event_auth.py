import unittest

from integrations.event_contract import SOURCE_KINDS
from integrations.fixture_auth import FixtureVerifier, MAX_EVENTS, fixture_tag

KEY = b"a" * 32
OTHER = b"b" * 32


def event(source="mcp-guardian", number=1):
    return {"schema_version": 1, "event_id": f"{number:032x}",
            "correlation_id": "f" * 32, "source": source,
            "kind": SOURCE_KINDS[source], "finding": "deny"}


class FixtureAuthTests(unittest.TestCase):
    def test_valid_mac_never_grants_permission(self):
        item = event()
        result = FixtureVerifier({"mcp-guardian": KEY}).verify(item, fixture_tag(item, KEY))
        self.assertTrue(result["fixture_mac_verified"])
        self.assertFalse(result["source_authenticated"])
        self.assertFalse(result["authorization_granted"])

    def test_mutation_and_wrong_key_do_not_consume_event(self):
        item = event()
        tag = fixture_tag(item, KEY)
        verifier = FixtureVerifier({"mcp-guardian": KEY})
        for changed, mac in ((dict(item, finding="allow"), tag),
                             (item, fixture_tag(item, OTHER)), (item, "invalid")):
            with self.assertRaises(ValueError):
                verifier.verify(changed, mac)
        self.assertTrue(verifier.verify(item, tag)["fixture_mac_verified"])

    def test_unconfigured_source_and_cross_source_substitution(self):
        item = event("arx")
        verifier = FixtureVerifier({"mcp-guardian": KEY, "arx": OTHER})
        with self.assertRaises(ValueError):
            verifier.verify(item, fixture_tag(item, KEY))
        unconfigured = event("noetra")
        with self.assertRaises(ValueError):
            verifier.verify(unconfigured, fixture_tag(unconfigured, KEY))

    def test_replay_rejected_even_when_payload_changes(self):
        verifier = FixtureVerifier({"mcp-guardian": KEY})
        item = event()
        verifier.verify(item, fixture_tag(item, KEY))
        changed = dict(item, finding="allow")
        for replay in (item, changed):
            with self.assertRaises(ValueError):
                verifier.verify(replay, fixture_tag(replay, KEY))

    def test_capacity_fails_closed_without_eviction(self):
        verifier = FixtureVerifier({"mcp-guardian": KEY})
        for n in range(MAX_EVENTS):
            item = event(number=n)
            verifier.verify(item, fixture_tag(item, KEY))
        for n in (0, MAX_EVENTS):
            item = event(number=n)
            with self.assertRaises(ValueError):
                verifier.verify(item, fixture_tag(item, KEY))

    def test_distinct_keys_and_canonical_order(self):
        for config in ({}, {"arx": b"short"}, {"arx": KEY, "noetra": KEY},
                       {"unknown": KEY}):
            with self.assertRaises(ValueError):
                FixtureVerifier(config)
        item = event()
        self.assertEqual(fixture_tag(item, KEY),
                         fixture_tag(dict(reversed(list(item.items()))), KEY))
