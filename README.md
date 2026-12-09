# MCP Guardian

![MCP Guardian](assets/banner.svg)

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Roadmap](docs/ROADMAP.md) · [Architecture](docs/ARCHITECTURE.md)

[![CI](https://github.com/clauberson/mcp-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/clauberson/mcp-guardian/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Status: experimental foundation — pre-release.** No production security guarantee.

Local-first security inventory and change review for MCP agent configurations.

## Available today

Inventory server aliases from an explicitly supplied JSON configuration containing an mcpServers object. Do not read environment values, command arguments or URLs into output; never connect to or execute servers.

## Quick start

Requires Python 3.11+; no third-party runtime packages.

```sh
git clone https://github.com/clauberson/mcp-guardian.git
cd mcp-guardian
python3 -m mcp_guardian examples/config.json
python3 -m unittest discover -s tests -v
```

Expected behavior: {"schema_version":1,"servers":[{"name":"demo","transport":"stdio"}]}

For explicit format selection and optional alias redaction, see [input formats and privacy](docs/FORMATS_PRIVACY.md).

For a reproducible synthetic offline demo, run `python examples/demo_offline.py` and read [the walkthrough](docs/DEMO.md). Offline policy results are not enforcement.

## Architecture

```mermaid
flowchart LR
    A[Explicit local JSON] --> B[Validate shape and size]
    B --> C[Allowlisted fields]
    C --> D[Deterministic JSON report]
```

See [architecture and threat model](docs/ARCHITECTURE.md) for boundaries and assumptions.

## Limitations

No live capability discovery, permission enforcement, client auto-discovery or malicious-server detection. Server aliases may be sensitive; review reports before sharing.

## Roadmap and contributions

See [ROADMAP](docs/ROADMAP.md) and [GitHub issues](https://github.com/clauberson/mcp-guardian/issues) for planned capabilities. Unimplemented features are not presented as available.

Read [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and [CODE_OF_CONDUCT](CODE_OF_CONDUCT.md). Use authorized systems and synthetic examples; do not submit credentials or confidential source.

Licensed under [Apache-2.0](LICENSE).
