import json
import unittest

from lab.wire_reference import decode_frame, MAX_FRAME


def frame(value):
    return json.dumps(value, ensure_ascii=True).encode("utf-8") + b"\n"


class WireReferenceTests(unittest.TestCase):
    def test_request_and_notification_metadata(self):
        request = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                   "params": {"name": "demo", "arguments": {"token": "synthetic-secret"}}}
        self.assertEqual(decode_frame(frame(request)), {"kind": "request", "id": 7, "method": "tools/call"})
        request["id"] = "7"
        self.assertEqual(decode_frame(frame(request))["id"], "7")
        self.assertEqual(decode_frame(frame({"jsonrpc": "2.0", "method": "notifications/initialized"})),
                         {"kind": "notification", "method": "notifications/initialized"})

    def test_responses_omit_payload_and_error_text(self):
        self.assertEqual(decode_frame(frame({"jsonrpc": "2.0", "id": 1, "result": {"secret": "synthetic"}})),
                         {"kind": "response", "id": 1, "success": True})
        self.assertEqual(decode_frame(frame({"jsonrpc": "2.0", "id": 1,
                                            "error": {"code": -32603, "message": "synthetic-secret"}})),
                         {"kind": "response", "id": 1, "success": False})

    def test_strict_invalid_shapes(self):
        valid = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        for data in ([valid], dict(valid, jsonrpc="1.0"), dict(valid, id=True),
                     dict(valid, id=None), dict(valid, id=1.5), dict(valid, id=""),
                     dict(valid, id="\u001b"), dict(valid, id=2**63), dict(valid, params=[]),
                     dict(valid, method="unsupported"), dict(valid, result={}),
                     {"jsonrpc": "2.0", "method": "ping"},
                     {"jsonrpc": "2.0", "id": 1, "method": "notifications/initialized"},
                     {"jsonrpc": "2.0", "id": 1, "result": {}, "error": {}},
                     {"jsonrpc": "2.0", "id": 1, "error": {"code": True, "message": "synthetic"}}):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "^unsupported or invalid fixture envelope$"):
                decode_frame(frame(data))

    def test_framing_duplicates_and_encoding(self):
        for raw in (b'', b'{}', b'{}\n{}\n', b'\xff\n', b'\xef\xbb\xbf{}\n',
                    b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}\n',
                    b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":1,"a":2}}\n',
                    b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":NaN}}\n',
                    b'x' * (MAX_FRAME + 1) + b'\n'):
            with self.assertRaisesRegex(ValueError, "^unsupported or invalid fixture envelope$"):
                decode_frame(raw)
