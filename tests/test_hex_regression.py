import secrets
import unittest
from aegis_cyber_agent.models import MockProvider

class HexRegressionTests(unittest.TestCase):
    def action(self, value):
        return MockProvider().next_action({"task": {"inputs": {}}, "history": [{"action": {"tool": "decode"}, "observation": {"ok": True, "data": value}}]}, 1).action

    def test_random_hex_is_decoded_without_answer_knowledge(self):
        for _ in range(30):
            value = secrets.token_bytes(20).hex().upper()
            action = self.action(value)
            self.assertEqual(action["tool"], "decode")
            self.assertEqual(action["arguments"], {"text": value, "encoding": "hex"})

    def test_malformed_or_oversized_hex_does_not_loop(self):
        for value in ["abc", "xyz", "aa" * 4097, "not a clue"]:
            self.assertEqual(self.action(value)["type"], "stop")
