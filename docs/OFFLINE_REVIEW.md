# Offline review (experimental)

Run from the checkout using only synthetic or explicitly authorized JSON files:

    python -m mcp_guardian examples/config.json > snapshot.json
    python -m mcp_guardian_review diff snapshot.json snapshot.json --stable-aliases
    python -m mcp_guardian_review policy snapshot.json examples/review-policy.json --stable-aliases --fail-on non-allow

Diff reports added, removed and transport-changed aliases, plus unknown transports. Both commands require explicit confirmation of stable aliases. Do not compare snapshot-local pseudonyms as identifiers. Inventory diff cannot compare actual tool capabilities. A separate offline comparator for unverified declarations is described in ADR-002; neither proves runtime behavior. Unknown extra snapshot fields are rejected instead of silently treated as safe.

Policy rules require a version 1 object with a rules array. Every rule has unique nonempty id, effect allow/deny, and a nonempty match object with exact name and/or transport. Match fields are conjunctive; deny overrides allow. Unknown transport or no matching allow results in unknown, except explicit deny. Unsupported fields are rejected with sanitized diagnostics. Findings include matched rule IDs and only the normalized name/transport evidence. An allow is an offline policy finding, not live authorization or a safety guarantee.

Review limits: 256 servers per snapshot, 256 rules per policy, 128 characters per alias or rule identifier, in addition to the existing JSON byte and depth limits. Larger reports are unsupported rather than silently truncated. These bounds limit comparison and report amplification.

Exit 0 means review completed; 2 means invalid arguments/input; optional --fail-on deny or non-allow returns 3 if the selected finding is present. Reports remain on stdout; no input mutation. Alias and rule IDs may be sensitive: review reports before sharing. No network, server execution, live capability discovery or enforcement. Installed command: mcp-guardian-review. See docs/PACKAGING.md.
