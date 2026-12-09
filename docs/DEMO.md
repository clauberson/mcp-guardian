# Offline review walkthrough

No runtime dependencies beyond Python 3.11+. From a fresh checkout, run:

    python examples/demo_offline.py
    python -m unittest discover -s tests -v

The script creates synthetic before/after configurations in memory. It adds a hypothetical remote server and evaluates the fixture policy. Expected findings: demo allow, new-remote deny, one added server, enforcement false. No endpoint or command is contacted or executed. The result is reproducible and contains no fixture command, URL or token value.

To inspect authorized local configurations, first review docs/FORMATS_PRIVACY.md. Use --redact-aliases for sharing a standalone inventory, not stable identity comparison. For diff and policy review, supply stable aliases and review report privacy as documented in docs/OFFLINE_REVIEW.md. An allow or deny is a declaration-level finding only, not actual permission enforcement.

Do not publish real credentials, unreviewed reports or private vulnerability details. See SECURITY.md and CONTRIBUTING.md. No production readiness claim.
