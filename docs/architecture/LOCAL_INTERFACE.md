# Local interface foundation

Refs #15, DEC-009. Initial read-only console summary of an explicit offline inventory:

    python -m mcp_guardian examples/config.json > snapshot.json
    python -m mcp_guardian_status snapshot.json --language pt-BR

The view emits only aggregate counts and static localized text, without raw aliases or escape sequences from input. Unknown declarations remain unknown. It does not claim active protection or consume policy/approval state. No writes, browser, listener, telemetry or network. The packaged CLI entry point is mcp-guardian-status. It still provides offline counts only; it is not a TUI, desktop or runtime monitor.

Future TUI and native desktop must be clients of the authenticated Rust control process, never independent authorization engines. A separate trusted approval surface must bind exact operations and present identity, destination, parameter summary, expiry and policy revision. It must not let untrusted agent text impersonate controls; default deny on unavailable authority. Privileged requests, approval and lockdown require a separate reviewed IPC contract. Enterprise web is optional, disabled by default. No UI framework selected yet.

Accessibility, keyboard navigation, Portuguese/English localization, minimal data rendering and clear separation between observation, simulation and enforcement are requirements. GUI and trusted approval workflows are not implemented by this prototype.
