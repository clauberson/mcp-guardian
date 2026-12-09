# Typed protocol correlation prototype

Refs #12. Adds a bounded Rust session state machine for synthetic, client-initiated request/response flows: new, initializing, awaiting initialized notification, ready, closed. Request IDs retain integer/string type; reuse and unsolicited responses are rejected. Limits: 64 pending requests, 4096 distinct request IDs per session, text IDs up to 128 UTF-8 bytes without control characters. Close the session when its budget is exhausted. No payload is kept in the correlation state.

This deliberately supports only typed fixture initialization, ping, tools/list and tools/call. It does not parse JSON-RPC, enforce actual MCP versions or negotiated capabilities, handle server-originated requests or other notification types, implement timeouts or forward traffic. The supplied negotiation result is untrusted synthetic evidence, not authenticated proof. Response errors and mismatched IDs require explicit transport-level error handling before any real connection.

Next steps: review and lock a JSON parser dependency, enforce duplicate-key and message size policy, decode strict wire envelopes, bind correlation to authenticated transport/session and implement timeouts and cleanup. Then validate real stdio and Streamable HTTP against authorized synthetic endpoints. No active authorization or compatibility claim.
