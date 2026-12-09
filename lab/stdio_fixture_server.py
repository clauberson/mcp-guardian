"""Fixed synthetic stdio endpoint for lab tests; never executes tool arguments."""
import json
import sys


def handle(message, state):
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise ValueError("invalid fixture message")
    method = message.get("method")
    if state == "new" and method == "initialize" and message.get("id") == 1:
        return {"jsonrpc": "2.0", "id": 1, "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "synthetic-stdio", "version": "1"}}}, "initialized"
    if state == "initialized" and method == "notifications/initialized" and "id" not in message:
        return None, "ready"
    if state == "ready" and method == "tools/list" and message.get("id") == 2:
        return {"jsonrpc": "2.0", "id": 2, "result": {"tools": [
            {"name": "fixture", "description": "Fixed synthetic fixture",
             "inputSchema": {"type": "object", "properties": {}}}]}}, "ready"
    if (state == "ready" and method == "tools/call" and message.get("id") == 3
            and message.get("params") == {"name": "fixture", "arguments": {}}):
        return {"jsonrpc": "2.0", "id": 3, "result": {
            "content": [{"type": "text", "text": "synthetic-result"}]}}, "done"
    raise ValueError("unsupported fixture message")


def main():
    state = "new"
    for _ in range(4):
        raw = sys.stdin.buffer.readline(8193)
        if not raw.endswith(b"\n") or len(raw) > 8192:
            return 2
        try:
            message = json.loads(raw.decode("utf-8"))
            response, state = handle(message, state)
        except (ValueError, UnicodeError):
            return 2
        if response is not None:
            print(json.dumps(response, sort_keys=True), flush=True)
    return 0 if state == "done" else 2


if __name__ == "__main__":
    raise SystemExit(main())
