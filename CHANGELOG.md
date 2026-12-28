# Changelog

## Unreleased

- Bounded frame reader now matches the documented rule that delimiters sit outside the limit: exactly `MAX_FRAME` bytes of content are accepted with CRLF as with LF, while `MAX_FRAME + 1` stays Oversized with either delimiter and the reader buffer remains capped at `MAX_FRAME + 1` (Refs #12).
- Policy divergence at approval-consumption time now burns the ticket instead of leaving it pending until expiry: spending a `require_approval` ticket on a tool the current policy denies or allows outright forwards nothing, closes the session and removes the ticket, so it holds no ledger capacity and cannot be retried if policy flips back (Refs #13).
- Synthetic conformance vectors for the interoperability observation v1 envelope, with schema/validator parity tests (#16). Local agreement only: no ARX/NOETRA compatibility, authentication or transport is added or claimed.
- Status CLI `--json` output with aggregate counts only (inventory, optional changes and policy findings marked as not authorization); no aliases or input text, sanitized errors unchanged (Refs #15).
- Additional negative framing/envelope tests for the Rust wire parser and bounded frame reader (shape, id, params and error-response negatives; CRLF-empty, oversized/truncated edges, interrupted and failing readers). Tests only; no production behavior changed (Refs #12).
- Additional synthetic authorization fixture tests (#13): exact expiry-boundary ticks, fabricated tickets, failed consumption burning the ticket, cross-ticket approval isolation, capacity released by expiry, exact size/TTL bounds, policy divergence at consumption time, canonical argument key-order equivalence and fractional-number rejection. Tests only; no production code, approver, UI or gateway change.
- Inventory, review, manifest and status inputs must now be regular files. Directories, devices and FIFOs are rejected with the existing sanitized diagnostics instead of being opened, so a special file cannot block a CLI indefinitely. Symlinks to regular files still work.
- Data-protection threat-to-control matrix (`docs/security/DATA_PROTECTION_MATRIX.md`) mapping each threat-model row to existing fixture/offline evidence and explicit gaps (#14). Documentation only: no DLP, secret broker, sandbox or other control is implemented or claimed, and #14 remains open.

## v0.2.0 — experimental pre-release

- Homologation record for the v0.1.0 experimental pre-release, with reproducible SBOM fingerprint and recorded limitations (#60, PR #62).
- Deterministic local lab scaffold for the isolated VM evidence work: topology declaration, synthetic framing probes and an evidence bundle that keeps every VM scenario explicitly `not_run` (#18, PR #63).
- VM evidence playbook and strict manifest assembler for assembling versioned evidence manifests from explicitly supplied artifacts (#18, PR #64).
- Operation-bound trusted approval authority fixture: approvals bound to the exact operation (including request ID and canonical argument bytes), fail-closed on numbers that would lose precision, and rejection of server responses for calls still held for approval (#13, PR #65).
- M8ven Trust Index listing claimed by the publisher, with badge in the README (PR #61).

No live discovery or enforcement is available. The lab scaffold executes no VM and proves no security property; VM scenarios remain unexecuted (#18). Approvals remain a synthetic in-process fixture: no authenticated human approver, IPC/UI surface or production grant exists (#13).

This GitHub source pre-release is experimental; it is not production-ready or a security certification.
The Python package remains a development snapshot; no package distribution or signed artifact is published by this source tag (#17).

## v0.1.0 — experimental pre-release

- Initial experimental CLI foundation, bilingual documentation and CI.
- Strict bounded JSON ingestion and unknown classification for ambiguous transport declarations.
- Explicit supported configuration shapes, optional snapshot-local alias pseudonyms and sanitized CLI diagnostics.
- Deterministic offline inventory comparison and declarative policy review.
- Approved strategic decisions and project governance documentation.
- Reproducible synthetic offline demonstration.

No live discovery or enforcement is available.

This GitHub source pre-release is experimental; it is not production-ready or a security certification.
The Python package remains a development snapshot (0.1.0.dev0); no package distribution or signed artifact is published by this source tag.
