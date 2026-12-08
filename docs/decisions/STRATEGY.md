# Strategic decisions — 2026-12-08

Status: approved in the strategic interview; implementation authorized by DEC-014. These are product direction decisions, not claims of implemented functionality.

| ID | Choice | Decision |
| --- | --- | --- |
| DEC-001 | D | Modular full security platform for AI agents using MCP. |
| DEC-002 | D | Individuals, teams, security professionals and enterprises; progressive modular adoption. |
| DEC-003 | C | Open Core: preserve Apache-2.0 community core and essential protections; commercial modules separate. |
| DEC-004 | D | Rust for critical authorization and mediation; Python for analysis and integrations. Incremental migration. |
| DEC-005 | D | Defense in depth: configuration, protocol, behavior, data, isolation, integrity and supply chain. |
| DEC-006 | D | SCAN, OBSERVE, SIMULATE, ENFORCE, INTERACTIVE, ISOLATE and LOCKDOWN; deterministic authorization. |
| DEC-007 | D | Progressive cross-platform, vendor-neutral adapters; Linux first. |
| DEC-008 | D | Local-first, privacy by design, telemetry off, explicit external communication and optional self-hosting. |
| DEC-009 | D | CLI, TUI, native desktop, optional enterprise web; same security boundary. |
| DEC-010 | D | Optional authenticated interoperability with independent security products; no required dependencies. |
| DEC-011 | C | Dedicated isolated VM lab with synthetic scenarios and reproducible evidence; conventional automated tests retained. Full independent-audit option D was not selected. |
| DEC-012 | D | Open contributions and AI-assisted implementation, human control over sensitive decisions, merges and releases. |
| DEC-013 | D | Progressive multichannel distribution, signed artifacts, offline updates and verification. |
| DEC-014 | D | Integrated priority-based implementation; autonomous issues, branches, tests and PRs; human approval of exact SHA for merges and separate authorization for releases. |

## Boundaries

The existing offline scanner remains read-only. Future active mediation requires separate implementation, documented trust boundaries and validation. Unknown results are not evidence of safety. No production security claims before proof. No changes to other repositories without specific authorization. No credentials, private keys or confidential artifacts in public repositories.

Specific frameworks, packaging channels, performance targets and detailed implementation choices remain subject to ADRs and validation. The decisions do not authorize a merge or release.
