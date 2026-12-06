import unittest
from mcp_guardian import inventory

class InventoryTests(unittest.TestCase):
    def test_allowlist_and_order(self):
        report = inventory({"mcpServers": {"z": {"url": "secret-url"}, "a": {"command": "secret-command", "env": {"TOKEN": "secret"}}}})
        self.assertEqual(report, {"schema_version": 1, "servers": [{"name": "a", "transport": "stdio"}, {"name": "z", "transport": "remote"}]})
        self.assertNotIn("secret", str(report))

    def test_invalid_shape(self):
        for data in ([], {}, {"mcpServers": []}, {"mcpServers": {"bad": 3}}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                inventory(data)

    def test_unknown_transport(self):
        self.assertEqual(inventory({"mcpServers": {"x": {}}})["servers"][0]["transport"], "unknown")
