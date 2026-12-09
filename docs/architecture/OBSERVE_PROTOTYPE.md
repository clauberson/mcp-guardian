# OBSERVE fixture prototype

Refs #12. The Rust library now contains bounded newline-delimited UTF-8 framing and an in-process typed fixture adapter. The framing helper rejects incomplete, empty, invalid-UTF-8 and oversized frames (64 KiB excluding LF; CR counts toward the bound). A failed stream must be discarded. This is a prerequisite for stdio, not JSON-RPC validation. It never opens a pipe, launches a process or connects to a network endpoint.

The fixture session has new, ready and closed states. Valid fixture calls run exactly once even when offline policy findings are deny, unknown or evaluation error. Invalid lifecycle/identity/size inputs are rejected as structural errors, not policy blocking. Observations contain only an optional finding and whether the synthetic fixture succeeded. No argument bytes or response contents are included. This is not a trusted audit record.

Next gates: select reviewed JSON parser with duplicate-field handling; validate protocol version and request/response correlation; implement authenticated IPC and explicit real transport adapters; validate actual forwarding and bypass boundaries in the lab. The typed fixture does not authenticate callers or authorize operations. No live MCP compatibility claim.
