"""Offline update metadata preflight; no signature verification or installation."""
from datetime import datetime, timezone
import hashlib
import hmac
import re
from scripts.artifact_integrity import validate_manifest
from mcp_guardian import load_config, MAX_BYTES

SHA = re.compile(r"[0-9a-f]{64}")
CHANNELS = frozenset({"experimental", "stable"})
MAX_SEQUENCE = 2**63 - 1
MAX_VALIDITY_SECONDS = 30 * 24 * 60 * 60
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def _timestamp(value):
    if not isinstance(value, str) or not UTC.fullmatch(value):
        raise ValueError("invalid update timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def preflight(raw, *, trusted_sha256, expected_channel, installed_sequence, now):
    """Check exact bytes against independently trusted digest and local state.

    Caller provides trusted channel, highest accepted sequence and UTC time.
    This function does not authenticate those inputs, persist state or grant
    permission to install. Do not use an untrusted manifest as its own anchor.
    """
    if (not isinstance(raw, bytes) or len(raw) > MAX_BYTES
            or not isinstance(trusted_sha256, str) or not SHA.fullmatch(trusted_sha256)
            or not isinstance(expected_channel, str) or expected_channel not in CHANNELS
            or type(installed_sequence) is not int or not 0 <= installed_sequence <= MAX_SEQUENCE
            or not isinstance(now, datetime) or now.tzinfo is not timezone.utc):
        raise ValueError("invalid trusted update context")
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), trusted_sha256):
        raise ValueError("update metadata digest mismatch")
    data = load_config(raw)
    if (not isinstance(data, dict) or set(data) != {
            "schema_version", "channel", "sequence", "issued_utc", "expires_utc", "integrity"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or data["channel"] != expected_channel
            or type(data["sequence"]) is not int
            or not installed_sequence < data["sequence"] <= MAX_SEQUENCE):
        raise ValueError("invalid channel, version or update sequence")
    issued, expires = _timestamp(data["issued_utc"]), _timestamp(data["expires_utc"])
    if not issued <= now < expires or (expires - issued).total_seconds() > MAX_VALIDITY_SECONDS:
        raise ValueError("update metadata outside validity window")
    artifacts = validate_manifest(data["integrity"])
    return {"schema_version": 1, "metadata_preflight_passed": True,
            "candidate_sequence": data["sequence"], "channel": expected_channel,
            "artifact_count": len(artifacts), "signature_verified": False,
            "artifact_contents_verified": False, "rollback_state_persisted": False,
            "installation_authorized": False}
