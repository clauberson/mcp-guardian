"""Offline synthetic MAC verification. Not a transport or authorization grant."""
import hashlib
import hmac
import json
import re

from integrations.event_contract import SOURCE_KINDS, validate_event

TAG = re.compile(r"[a-f0-9]{64}")
DOMAIN = b"mcp-guardian/interop-fixture/v1\x00"
MAX_EVENTS = 256


def _message(event):
    return DOMAIN + json.dumps(validate_event(event), sort_keys=True,
                               separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _valid_key(key):
    return isinstance(key, bytes) and len(key) == 32


def fixture_tag(event, key):
    """Synthetic producer helper; key must come from test configuration."""
    if not _valid_key(key):
        raise ValueError("invalid fixture key")
    return hmac.new(key, _message(event), hashlib.sha256).hexdigest()


class FixtureVerifier:
    """Process-local fixture verifier; no persistence, networking or grants.

    Keys must be distinct, provisioned out of band for each expected source.
    An exhausted instance stops accepting events; no eviction or auto-reset.
    An instance is single-threaded and must not be shared across workers.
    """

    def __init__(self, keys):
        if (not isinstance(keys, dict) or not keys
                or any(source not in SOURCE_KINDS or not _valid_key(key)
                       for source, key in keys.items())
                or len(set(keys.values())) != len(keys)):
            raise ValueError("invalid fixture key configuration")
        self._keys = dict(keys)
        self._seen = set()

    def verify(self, event, tag):
        validated = validate_event(event)
        source = validated["source"]
        key = self._keys.get(source)
        if key is None or not isinstance(tag, str) or not TAG.fullmatch(tag):
            raise ValueError("fixture verification rejected")
        expected = fixture_tag(validated, key)
        if not hmac.compare_digest(expected, tag):
            raise ValueError("fixture verification rejected")
        identity = (source, validated["event_id"])
        if identity in self._seen or len(self._seen) >= MAX_EVENTS:
            raise ValueError("fixture verification rejected")
        self._seen.add(identity)
        return {"schema_version": 1, "observation": validated,
                "fixture_mac_verified": True, "source_authenticated": False,
                "authorization_granted": False}
