# Synthetic data boundary

Refs #14, DEC-005/008, lab scenarios L02/L10. This pure Rust fixture model checks an explicitly supplied destination label against an exact allowlist and a bounded byte payload against configured synthetic canaries. It returns only a fixed finding and mode-specific decision. An active mode blocks unknown destinations and canary matches; valid clear input merely continues evaluation, never grants authorization. Observe and simulate remain descriptive; malformed inputs and lockdown block. It performs no I/O, persistence, credential access or runtime dispatch.

Bounds: 32 destination labels, 16 nonempty canaries of at most 128 bytes each, 64 KiB payload. Tests cover exact matching, invalid configuration, payload bounds, mode behavior and absence of payload in returned metadata.

This is not a real DLP system, classifier, authenticated destination resolver, secret broker or sandbox. It cannot detect encoded, transformed, split, compressed or encrypted secrets, nor establish actual destinations or server-internal behavior. No real secrets should be supplied. Integrate only after trusted destination binding, complete protocol framing, independent enforcement review and VM evidence. No coverage of unmediated paths. Existing scanner and fixture relay remain unchanged.
