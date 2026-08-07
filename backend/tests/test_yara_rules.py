from __future__ import annotations

import unittest
from pathlib import Path

import yara


class YaraRuleTests(unittest.TestCase):
    def test_bundled_static_triage_rules_compile_without_warnings(self) -> None:
        rules_path = Path(__file__).parents[2] / "rules" / "sentinel-static.yar"

        rules = yara.compile(filepath=str(rules_path), error_on_warning=True)

        self.assertIsNotNone(rules)


if __name__ == "__main__":
    unittest.main()
