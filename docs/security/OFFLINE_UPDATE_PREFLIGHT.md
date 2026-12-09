# Offline update metadata preflight

Refs #17 (partial), DEC-013. The library-only Python preflight validates bounded version-1 metadata, an exact independently trusted SHA-256 digest, the explicitly configured experimental or stable channel, strictly increasing sequence, UTC validity window (maximum 30 days), and the existing artifact manifest contract. No network or installer is invoked.

The caller must provide an independently authenticated digest, reliable UTC clock, expected channel and highest accepted sequence from protected durable local state. The helper cannot establish the trustworthiness of these inputs. It validates metadata structure and compares the sequence against the supplied floor, but it does not persist or atomically advance that floor. A candidate sequence alone does not demonstrate rollback protection across process restarts, failed installations or local state tampering.

Metadata fields: schema_version (1), channel, sequence (positive integer, up to 2^63-1), issued_utc, expires_utc (YYYY-MM-DDTHH:MM:SSZ) and integrity (existing artifact integrity manifest). Digest covers the exact input bytes. No signature verification, artifact content verification, installation authorization or provenance claim is made. Six synthetic test methods cover accepted metadata, digest mismatch, stale or repeated sequence, wrong channel, expiry, schema and context validation.

Before real releases, separately review signature verification anchored in human-custodied trusted keys, key rotation and revocation, durable rollback state, recovery, artifact integrity and SBOM/provenance; validate in the isolated lab. Do not use this helper as an updater. No official keys, publication or distribution changes are involved.
