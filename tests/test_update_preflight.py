import hashlib
import json
import unittest
from datetime import datetime, timezone

from scripts.update_preflight import preflight

NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)


def metadata(**changes):
    data = {"schema_version": 1, "channel": "experimental", "sequence": 2,
            "issued_utc": "2026-01-01T00:00:00Z", "expires_utc": "2026-01-03T00:00:00Z",
            "integrity": {"schema_version": 1, "kind": "artifact_integrity",
                          "artifacts": [{"name": "fixture.whl", "size": 1, "sha256": "a"*64}]}}
    data.update(changes)
    return json.dumps(data, sort_keys=True).encode()


def check(raw, **changes):
    context = {"trusted_sha256": hashlib.sha256(raw).hexdigest(),
               "expected_channel": "experimental", "installed_sequence": 1, "now": NOW}
    context.update(changes)
    return preflight(raw, **context)


class UpdatePreflightTests(unittest.TestCase):
    def test_valid_metadata_never_authorizes_install(self):
        result = check(metadata())
        self.assertTrue(result["metadata_preflight_passed"])
        self.assertEqual(result["candidate_sequence"], 2)
        for key in ("signature_verified", "artifact_contents_verified",
                    "rollback_state_persisted", "installation_authorized"):
            self.assertFalse(result[key])

    def test_trusted_digest_mismatch(self):
        with self.assertRaises(ValueError):
            check(metadata(), trusted_sha256="b"*64)

    def test_rollback_replay_and_channel_mismatch(self):
        for raw in (metadata(sequence=1), metadata(sequence=0), metadata(sequence=True),
                    metadata(channel="stable")):
            with self.assertRaises(ValueError):
                check(raw)
        with self.assertRaises(ValueError):
            check(metadata(), installed_sequence=2)

    def test_expired_future_and_overlong_window(self):
        for raw in (metadata(expires_utc="2026-01-02T00:00:00Z"),
                    metadata(issued_utc="2026-01-02T00:00:01Z"),
                    metadata(expires_utc="2026-03-01T00:00:00Z")):
            with self.assertRaises(ValueError):
                check(raw)

    def test_strict_metadata_and_artifact_contract(self):
        for raw in (metadata(extra="synthetic"), metadata(schema_version=True),
                    metadata(integrity={}), metadata(issued_utc="invalid"),
                    b'{"schema_version":1,"schema_version":1}'):
            with self.assertRaises(ValueError):
                check(raw)

    def test_invalid_trusted_context(self):
        for context in ({"installed_sequence": True}, {"expected_channel": "other"},
                        {"now": datetime(2026, 1, 2)}, {"trusted_sha256": "short"}):
            with self.assertRaises(ValueError):
                check(metadata(), **context)
