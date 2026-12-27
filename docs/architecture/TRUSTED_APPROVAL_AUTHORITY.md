# Operation-bound approval authority

Refs #13, DEC-005/006, ADR-003. Synthetic, dependency-free Rust fixture authority. It is **not** an authenticated approver, a runtime gateway, a human UI or permission to execute a real tool. No production security claim is made.

## Trust boundary

`guardian-core::trusted_approval::TrustedApprovals` owns three things the older `approval` fixture delegates to callers:

1. the clock (monotonic `Instant` facade, or an injectable synthetic clock);
2. the approver identity, bound once at construction instead of accepted on each call;
3. the exact operation binding, computed from the decoded request and trusted local configuration.

`guardian-wire::session::authorized_gate::AuthorizedGate` owns the authority. The wire relay methods can request a ticket and consume it, but cannot approve: approval, rejection and revocation are available only through `ApprovalSurface`, returned by `gate.approvals()`. This is a structural separation of an in-process prototype, not cryptographic authentication. No IPC listener, subprocess, UI, credential store or network endpoint is introduced.

## Binding and canonicalization

`Operation` binds `principal`, `session`, `server`, `tool`, `request_id`, `parameters`, `destination` and `policy_revision`. Identifiers follow the core's bounded ASCII rule; parameters are limited to the existing 64 KiB frame bound. For `tools/call`, the trusted gate derives the tool name and the typed request ID from the decoded frame and serializes the arguments object with `serde_json::to_vec` (stable key order, no whitespace, no duplicate keys because the strict parser rejects them). A caller cannot supply a digest or display text for the binding. Reordering keys or whitespace in the original frame does not change the operation; changing any value, tool, request ID, session, destination or revision does.

Numbers that would be rounded by parsing are rejected before any ticket is created: integers above `u64::MAX` become `f64` in the strict parser, so two distinct values could otherwise serialize to identical binding bytes. This fail-closed rule also rejects fractional numbers; no rounded value is ever bound or forwarded under an approval.

No cryptographic digest is computed: exact bytes are compared in-process. Introducing a reviewed hash dependency would need a separate ADR and offline dependency validation. Nothing is logged or persisted beyond bounded synthetic state in memory.

## Decision path

- `INTERACTIVE` + `require_approval`: create a ticket, write nothing, keep the session open. Deny, unknown, policy errors, `ENFORCE`, `LOCKDOWN` and `SIMULATE` never create a ticket; `LOCKDOWN`/`SIMULATE` halt without any traffic.
- `relay_authorized(ticket, frame, writer)`: re-derive the operation (including request ID), re-evaluate policy, then `authorize` removes the ticket **before** any comparison. Success forward the already-validated frame exactly once. A write failure still consumes the ticket and closes the session; there is no retry.
- `relay_server` rejects and closes on any response whose request ID still has a held ticket: no request bytes reached the downstream, and accepting such a response would consume the correlation entry needed by the real response after forwarding. Once the ticket is consumed, the real response correlates normally.
- Revocation: `reject`, `revoke_session(principal, session)`, `revoke_revision(revision)`, `revoke_all` (lockdown) and clock regression all invalidate pending tickets. A configuration change that alters any bound field is detected as a mismatch on consumption.
- TTL is 1–120 seconds with whole-second granularity; quantization can shorten a lifetime by less than one second, never extend it. At most 64 tickets are pending.

## Tests and acceptance evidence

`cargo test --workspace --locked --offline` covers, with synthetic data only:

- denial, unknown, invalid policy and `ENFORCE` approval -> zero writes/flush, session closed;
- single-use, replay, cross-ticket reuse, every bound field, expiry, clock regression, bounds, capacity;
- L07: changing arguments or tool after approval -> `Mismatch`, ticket consumed, no downstream action;
- changing the request ID after approval -> `Mismatch`; rounded/oversized numeric arguments are rejected before any ticket exists;
- a response for a held call is rejected, while the real response after forwarding correlates and is written;
- changing trusted configuration fields after approval -> `Mismatch`;
- revocation by revision/session/all/reject and lockdown consumption;
- writer failure consumes the ticket without retry;
- the exact expiry-boundary tick (last valid tick succeeds, the expiry tick can neither approve nor authorize), fabricated tickets, ineligible or unapproved consumption burning the ticket, and capacity released when pending tickets expire;
- cross-ticket isolation: approving one ticket never authorizes another, and presenting one ticket for another operation is a mismatch that leaves the other ticket usable;
- policy divergence at consumption time (spending a `require_approval` ticket on a denied or allowed tool) forwards nothing and is detected before consumption, leaving the ticket pending while the session closes;
- canonical argument bytes ignore key order and whitespace, and fractional numbers (including nested) are rejected before any ticket exists, like rounded integers.

The VM scenario L07 in the isolated laboratory remains unexecuted; these tests only establish the synthetic prerequisite. A policy decision or test assertion is not proof of runtime blocking.

## Residual risk

Untrusted agent text, same-UID processes, a compromised host, alternate channels, policy tampering, real human identity, authenticated IPC and production execution are outside this prototype. `FixtureGate` and the older fixture ledger are unchanged; this new gate is not wired into any CLI, service or live transport.
