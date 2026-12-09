# ADR-004: staged advanced controls

Status: proposed, refs #14. Prefer deterministic authorization and OS-native isolation; no LLM decides permission. Advanced controls must expose unavailable/unknown states and avoid claiming complete protection.

1. Establish authenticated mediation and bounded request parsing (#12).
2. Establish operation-bound policy and approval authority (#13).
3. Introduce sanitized audit events and protected local retention.
4. Validate platform-specific isolation and destination controls with synthetic fixtures.
5. Add optional provenance and advisory analysis with offline capability; retain explicit trust and freshness metadata.
6. Review privacy and performance before adding any classifier. Classifier output is advisory only.

Each step requires independent implementation, acceptance criteria and reproducible evidence. No new dependency, service, network listener or privileged operation is introduced by this ADR.
