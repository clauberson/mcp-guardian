# ADR-003: Rust security boundary and staged mediation

Status: proposed implementation direction for #12 and #13. DEC-004, DEC-005 and DEC-006. The initial dependency-free guardian-core crate models deterministic decisions only. It neither authenticates callers nor authorizes actual operations. Do not integrate its Permit result into a live gateway before the trust boundary is implemented and reviewed.

## Proposed boundary

A dedicated Rust process owns policy loading, verified identity, request validation, authorization, approval state and audit decisions. Python and user interfaces are untrusted clients of a versioned authenticated IPC contract. Linux first: restricted Unix-domain socket, OS peer identity validation plus authenticated session context; Windows/macOS adapters require separate validation. Use OS-supported credential and access control mechanisms rather than inventing a cryptographic protocol.

Protocol adapters for explicitly configured stdio and Streamable HTTP are separate from the decision model. Validate negotiated MCP/JSON-RPC version, message shape, session identity and size limits; reject unsupported or ambiguous states. Never infer identity or trust from tool descriptions or model text. Use synthetic endpoints and strict resource limits for early tests. Legacy transports follow later compatibility evaluation. No transparent network interception or arbitrary process launching in this PR.

OBSERVE records proposed findings without policy blocking; SIMULATE evaluates fixtures without executing their operations. ENFORCE denies unknown and errors; INTERACTIVE may ask for separately trusted, operation-bound approval; LOCKDOWN blocks mediated operations. Absolute deny overrides approval. ISOLATE requires platform-specific enforcement beyond the protocol mediator. Runtime policies must also bind exact normalized operation, parameters, destination and session, not just the illustrative tool identifier. Approvals require expiration, single use, replay prevention and human identity; no approval implementation exists yet.

## Residual risks and gates

Unmediated traffic, compromised OS/admin, malicious server side effects, alternate channels and policy tampering are outside the prototype's protection. Do not claim coverage. Runtime adapter and approval implementation require separate PRs, integration tests, failure handling, privacy review and the isolated VM lab (#18). No production use. No unsafe Rust in the initial crate; review dependencies before adding them.

The prototype is tested with Cargo and no third-party crates. A descriptive Permit is not an authenticated grant. The choice of concrete IPC framework and protocol implementation remains open.
