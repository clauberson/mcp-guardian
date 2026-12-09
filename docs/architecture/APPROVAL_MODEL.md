# Experimental approval state model

Refs #13. This in-process Rust fixture model implements bounded pending state, exact binding comparison, expiry, single-use consumption and revocation. The binding includes principal, session, server, tool, destination, policy revision and a synthetic parameter digest. Absolute deny and non-interactive modes cannot be overridden. Missing, expired, unapproved, mismatched or replayed tickets are rejected. Clock regression clears pending state. Handles are not bearer tokens. No secrets or raw parameters are stored by the model.

The caller supplies mode, finding, identities, digest, time and fixture approval event. None are authenticated by this library. The prototype therefore must not be used as a runtime authorization authority. Future integration requires trusted session identity, canonical parameter hashing computed by the Rust authority, monotonic time, human approval through an independent authenticated UI, protected policy revision and atomic re-evaluation/consumption immediately before forwarding. A policy reload, lockdown or session termination must revoke affected approvals. A success here is not permission to execute a tool.

Tests cover only synthetic state transitions. The actual runtime gateway, UI and VM validation remain open. No IPC listener, network connection, subprocess or credential storage is introduced.

## Scoped lifecycle and monotonic fixture clock

The ledger now supports explicit negative decisions, including cancellation of a previously approved but unconsumed ticket. Revocation by exact principal/session pair preserves unrelated sessions; revocation by policy revision removes tickets bound to that revision. Lockdown can revoke all tickets. These are caller-triggered lifecycle hooks, not automatic integration with a listener, policy loader or runtime.

The optional TimedFixtureApprovals facade owns its ledger and samples a process-local monotonic Instant rather than accepting caller timestamps. TTL is bounded to 1–120 seconds, with whole-second granularity that may shorten a lifetime by less than one second. The legacy deterministic tick-based fixture remains available. Session and policy labels, the digest, mode, finding and approval events are still synthetic and supplied by the caller. This facade is not an authenticated approver or production permission mechanism. Five additional tests exercise cancellation, scoped revocation, lifetime bounds, single-use and expiry without sleep.

No additional dependencies, credentials, persistent storage or runtime dispatch are introduced.
