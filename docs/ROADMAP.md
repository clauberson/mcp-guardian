# Roadmap

All items below are planned, not released. Milestones are scope-based, not dated promises.

## 0.1.0 — Local inventory

- [ ] **Normalize two documented MCP client configuration formats** — Add explicit format selection and normalized declarations for two clients; use synthetic fixtures and document unsupported fields.
- [ ] **Define redaction and report privacy contract** — Threat-model config fields and aliases; provide optional alias redaction and sanitized diagnostic codes without logging raw JSON.
- [ ] **Version JSON schema and CLI exit codes** — Publish JSON schema and document stable output and exit codes; add integration tests for CLI success and invalid input.

## 0.2.0 — Change review

- [ ] **Implement deterministic baseline and capability-declaration diff** — Compare normalized offline snapshots; distinguish added, removed and changed declarations and unknown fields without storing secrets.
- [ ] **Add opt-in policy rules for configuration review** — Evaluate local allow/deny rules for declared transport and server names; provide explainable findings and configurable exit status.

## 0.3.0 — Community preview

- [ ] **Document safe workflows and publish reproducible demo** — Create sanitized sample configs and walkthrough for review of configuration changes; document limitations and contribution process.
- [ ] **Evaluate explicit offline tool manifest ingestion** — Design support for user-provided tool manifests only; define trust boundaries and schema for metadata and capabilities.

Release gates: passing CI, reviewed security boundaries, reproducible demo, updated changelog and honest limitations. No production readiness claim without evidence.
