"""Strict offline JSON-RPC fixture oracle. Not runtime authorization or a proxy."""
from mcp_guardian import load_config

MAX_FRAME = 64 * 1024
METHODS = {"initialize", "ping", "tools/list", "tools/call", "notifications/initialized"}


def _valid_id(value):
    return ((type(value) is int and -(2**63) <= value < 2**63)
            or (isinstance(value, str) and bool(value)
                and len(value.encode("utf-8")) <= 128
                and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)))


def _error():
    raise ValueError("unsupported or invalid fixture envelope")


def decode_frame(raw):
    """Accept one explicit LF-delimited UTF-8 fixture; return metadata only."""
    if (not isinstance(raw, bytes) or not raw.endswith(b"\n")
            or len(raw) > MAX_FRAME + 1 or b"\n" in raw[:-1]):
        _error()
    try:
        text = raw[:-1].decode("utf-8", errors="strict")
        if text.startswith("\ufeff"):
            _error()
        data = load_config(text.encode("utf-8"))
        if not isinstance(data, dict) or data.get("jsonrpc") != "2.0":
            _error()
        if "method" in data:
            if not set(data) <= {"jsonrpc", "method", "id", "params"}:
                _error()
            method = data["method"]
            if not isinstance(method, str) or method not in METHODS:
                _error()
            if "params" in data and not isinstance(data["params"], dict):
                _error()
            notification = method == "notifications/initialized"
            if notification != ("id" not in data):
                _error()
            if not notification and not _valid_id(data["id"]):
                _error()
            return {"kind": "notification" if notification else "request",
                    "method": method, **({"id": data["id"]} if not notification else {})}
        if not _valid_id(data.get("id")):
            _error()
        if set(data) == {"jsonrpc", "id", "result"}:
            return {"kind": "response", "id": data["id"], "success": True}
        if set(data) == {"jsonrpc", "id", "error"}:
            error = data["error"]
            if (not isinstance(error, dict) or not {"code", "message"} <= set(error)
                    or not set(error) <= {"code", "message", "data"}
                    or type(error["code"]) is not int or not isinstance(error["message"], str)):
                _error()
            return {"kind": "response", "id": data["id"], "success": False}
        _error()
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("unsupported or invalid fixture envelope") from None
