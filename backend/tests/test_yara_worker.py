from __future__ import annotations

import unittest

from backend.app.yara_worker import serialize_matches


class _Instance:
    offset = 4096
    matched_length = 6
    matched_data = b"AETHER"
    xor_key = 0


class _String:
    identifier = "$config"
    instances = [_Instance()]


class _Match:
    rule = "AetherDesk_Config"
    namespace = "soc"
    tags = ["rat", "high-confidence"]
    meta = {"family": "AetherDesk", "severity": 90}
    strings = [_String()]


class YaraWorkerTests(unittest.TestCase):
    def test_serializes_rule_metadata_and_bounded_string_instances(self) -> None:
        result = serialize_matches([_Match()])

        self.assertEqual(result[0]["rule"], "AetherDesk_Config")
        self.assertEqual(result[0]["namespace"], "soc")
        self.assertEqual(result[0]["meta"]["severity"], 90)
        self.assertEqual(result[0]["strings"][0]["identifier"], "$config")
        self.assertEqual(result[0]["strings"][0]["offset"], 4096)
        self.assertEqual(result[0]["strings"][0]["data_hex"], "414554484552")


if __name__ == "__main__":
    unittest.main()
