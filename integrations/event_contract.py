"""Offline validation of synthetic interoperability observations, not an IPC transport."""
import re

ID = re.compile(r"[a-f0-9]{32}")
SOURCE_KINDS = {
    "mcp-guardian": "policy_observation",
    "arx": "integrity_observation",
    "noetra": "environment_observation",
}
FINDINGS = ("allow", "deny", "unknown", "degraded")
FIELDS = {"schema_version", "event_id", "source", "kind", "finding", "correlation_id"}


def validate_event(event):
    if (not isinstance(event, dict) or set(event) != FIELDS
            or type(event["schema_version"]) is not int or event["schema_version"] != 1
            or not isinstance(event["source"], str) or event["source"] not in SOURCE_KINDS
            or event["kind"] != SOURCE_KINDS[event["source"]]
            or event["finding"] not in FINDINGS
            or any(not isinstance(event[key], str) or not ID.fullmatch(event[key])
                   for key in ("event_id", "correlation_id"))):
        raise ValueError("invalid interoperability observation")
    return dict(event)


def summarize_fixture(event):
    """Return a minimal unverified observation; never grant permissions."""
    validated = validate_event(event)
    return {"schema_version": 1, "observation": validated,
            "source_authenticated": False, "authorization_granted": False}
