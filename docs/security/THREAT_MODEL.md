# Threat model and staged controls

Status: proposed design, issue #14, DEC-005 and DEC-008. Current default branch contains an offline scanner and policy review only. Future controls below are not implemented or validated.

## Assets and trust boundaries

Protect operator authorization, policy integrity, credentials, tool identity, request parameters, data destinations, audit records and the host. Treat client messages, server descriptions, model text, external reports and declared capabilities as untrusted. The eventual Rust mediator is a separate process; Python and UI do not own authorization. An administrator or compromised kernel can bypass host-local controls. Unmediated paths and server-internal actions are not covered.

| Threat | Proposed control | Validation requirement |
| --- | --- | --- |
| Confused deputy / privilege escalation | Authenticated session, exact operation binding, deny precedence | Distinct fixture users and sessions; unknown or invalid evidence denied |
| Tool changes / misleading annotations | Versioned identity, trusted baseline, explicit review | Changed definition invalidates prior authorization; no trust based on text |
| Prompt injection | Separate untrusted content from policy authority | Synthetic instructions never grant permission |
| Secret exposure / egress | Minimal data flow, destination policy, redaction; secret broker | Synthetic canaries; verify actual destination and absence in logs |
| Filesystem and network access | OS-enforced sandbox and least privilege | Independent observation of fixture state, path and network boundaries |
| Supply chain | Verified artifacts, SBOM, dependency review and optional CVE correlation | Synthetic invalid signature and stale advisory fixtures; unknown is unknown |
| Resource exhaustion | Bounded messages, timeouts, quotas and concurrency | Resource budgets and bounded errors |
| Audit tampering | Restricted writer and authenticated checkpoints | Modified records detected against a separately trusted checkpoint |
| Policy tampering / outage | Protected policy loading, version binding, fail-closed active mode | Invalid policy and unavailable authority deny mediated operation |

## Privacy and data lifecycle

Default no payload persistence, no external telemetry. Audit only necessary sanitized identifiers, decision, policy version and timestamp; identifiers may still be sensitive. No raw tool descriptions, prompts, secrets, arguments or responses in routine audit. Local opt-in diagnostic captures require separate authorization and retention. Use OS credential store where available; avoid implementing a custom vault before threat review. External advisory updates are opt-in and must not upload local inventory. Offline databases need provenance and freshness indicators.

## Isolation and supply chain

Linux is first candidate; evaluate Landlock, namespaces, seccomp and resource limits with separate platform probes. Never silently claim equivalent isolation on Windows or macOS. If required controls are unavailable, fail closed in ISOLATE/ENFORCE; report unsupported capability. A protocol proxy alone is not a sandbox. Supply-chain decisions require signed metadata anchored in trusted keys and explicit artifact identity. A CVE match is evidence of a potential dependency issue, not proof of exploitation or absence of risk.

## Gates

No production claims. Link each implemented control to regression and lab scenario (#18). Prioritize authenticated mediation and policy decision integrity before adding classifiers. Use only synthetic fixtures and authorized isolated systems. No actual sandbox, DLP, CVE monitor, secret broker or audit cryptography is implemented by this document.
