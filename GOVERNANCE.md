# Governance

The project follows [the approved strategic decisions](docs/decisions/STRATEGY.md). Community contributions and AI-assisted development are welcome. The owner and explicitly delegated human maintainers retain final authority.

- Scope changes in issues with acceptance criteria; use isolated branches and pull requests.
- Require appropriate tests and a technical review; record evidence, residual risk and the exact candidate SHA.
- A human authorized maintainer must explicitly approve that SHA before merging. Any changed candidate needs new approval. No self-approval by an agent.
- No direct pushes to the default branch, force pushes, bypass of checks or unauthorized releases.
- Close issues only after acceptance criteria are demonstrated and changes integrated where required.
- Restrict credentials and official signing keys to human custody; use synthetic data and test keys in tests.
- Preserve Apache-2.0 licensing of the existing community core. Separate future proprietary modules; owner approval required for licensing decisions.
- Private vulnerability reports follow SECURITY.md; do not publish sensitive reproductions.
- Repository branch rules, required CI and ownership must be verified; policy text alone is not enforcement.

See issue #9 for technical verification of repository controls. The dedicated isolated security laboratory is tracked in #18.
