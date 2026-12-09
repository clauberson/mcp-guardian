# Offline artifact integrity baseline

Refs #17 (partial), DEC-013. The experimental helper computes deterministic SHA-256/size manifests for explicit local regular files, and compares the exact supplied set against a reference manifest. It does not download or install anything, open manifest-controlled paths, sign artifacts, verify signatures or establish provenance.

    python scripts/artifact_integrity.py create dist/example.whl > integrity.json
    python scripts/artifact_integrity.py verify integrity.json dist/example.whl

Example filename is illustrative. Exit 0 match/creation, 2 invalid input, 3 mismatch. Output always identifies that authenticity is not verified. Only safe basenames are emitted, never full paths. File limits: 32 artifacts, 2 GiB per artifact, bounded manifest JSON. Duplicate names (case-insensitive), symlinks and nonregular files are unsupported. Use an isolated immutable staging directory; metadata comparisons are not protection against hostile concurrent file replacement. No claim of race-free verification.

A matching checksum is useful only with an independently trusted manifest. Official releases require a separate trusted signature/provenance design, keys under human custody, authenticated update metadata, anti-rollback, rotation and revocation procedures, SBOM and explicit release authorization. Never treat this helper as a secure updater or publish an official release using only hashes. Those gates remain open in #17.
