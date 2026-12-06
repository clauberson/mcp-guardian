# Architecture and threat model

## Current foundation

Inventory server aliases from an explicitly supplied JSON configuration containing an mcpServers object. Do not read environment values, command arguments or URLs into output; never connect to or execute servers.

```mermaid
flowchart LR
    A[Explicit local JSON] --> B[Validate shape and size]
    B --> C[Allowlisted fields]
    C --> D[Deterministic JSON report]
```

## Trust boundaries

- Input is explicitly selected by the operator and treated as untrusted data.
- The CLI operates locally; no network calls or subprocesses are needed by the analysis.
- Output is evidence limited to supported checks; unknown facts must not be interpreted as safe.
- Run against authorized input in a least-privilege environment. Protect reports and avoid concurrent mutations of input files during analysis.

## Known limitations

No live capability discovery, permission enforcement, client auto-discovery or malicious-server detection. Server aliases may be sensitive; review reports before sharing.

## ADR-001: initial implementation

Use Python 3.11+ and the standard library for a small, inspectable foundation and reproducible tests. Defer new dependencies until their security, licensing and maintenance impact has been evaluated. The implementation language is a starting decision, not a restriction on future architecture.

## Future design

Review the [roadmap](ROADMAP.md). Future integrations require explicit trust assumptions, fixture-driven tests and documented non-goals.
