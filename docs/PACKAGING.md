# Local Python packaging (experimental)

The development version is 0.1.0.dev0; no official release or PyPI ownership is claimed. Python >=3.11; no runtime dependencies. The build requires setuptools 80.9.0 and wheel 0.45.1. Prepare those tools from an approved source before using an offline environment.

From a checkout with those build tools available:

    python -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir dist .
    python scripts/check_package.py

Install the resulting wheel in an isolated environment with pip --no-index --no-deps and run mcp-guardian with a synthetic configuration. The script creates a temporary virtual environment and validates all four installed commands outside the checkout: mcp-guardian, mcp-guardian-review (diff and policy), mcp-guardian-manifest, and mcp-guardian-status (English and Portuguese). No server is launched.

CI tests Linux, Windows and macOS on Python 3.11 and 3.14. CI prepares build tools online; wheel building and installation use no package index. Versions are pinned, not hash-locked; signed/reproducible distribution and full dependency provenance are tracked in #17. Do not publish packages or claim platform support until relevant tests and approvals are recorded.
