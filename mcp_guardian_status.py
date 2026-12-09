"""Read-only, local console overview of an explicitly supplied inventory."""
import argparse
from pathlib import Path

from mcp_guardian_review import normalize_snapshot, read_json, SafeParser


def summarize(data):
    entries = normalize_snapshot(data)
    return {kind: sum(value == kind for value in entries.values())
            for kind in ("stdio", "remote", "unknown")}


def render(counts, language="en"):
    if language == "pt-BR":
        title, total, local, remote, unknown, notice = (
            "MCP Guardian | Inventário offline", "Servidores", "Local (stdio)",
            "Remoto", "Desconhecido", "Proteção ativa: não avaliada")
    elif language == "en":
        title, total, local, remote, unknown, notice = (
            "MCP Guardian | Offline inventory", "Servers", "Local (stdio)",
            "Remote", "Unknown", "Active protection: not assessed")
    else:
        raise ValueError("invalid language")
    return "\n".join((title, "-" * 40,
                      f"{total}: {sum(counts.values())}",
                      f"{local}: {counts['stdio']}",
                      f"{remote}: {counts['remote']}",
                      f"{unknown}: {counts['unknown']}", "", notice))


def main():
    parser = SafeParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--language", choices=("en", "pt-BR"), default="en")
    args = parser.parse_args()
    try:
        # Counts only: never render untrusted identifiers or terminal sequences.
        print(render(summarize(read_json(args.snapshot)), args.language))
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: invalid or unsupported status input\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
