from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from backend.app.analysis_pipeline import analyze_sample, normalize_tool_results


class _Spec:
    def __init__(self, available: bool = True) -> None:
        self.available = available


class _Registry:
    def __init__(self) -> None:
        self.specs = {name: _Spec(name != "peframe") for name in ("capa", "floss", "die", "yara", "peframe", "ssdeep")}


class _Runner:
    async def run(self, name: str, sample: Path) -> dict[str, object]:
        results: dict[str, object] = {
            "capa": {
                "rules": {
                    "inject process": {
                        "meta": {
                            "attack": [
                                {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion"},
                                {"id": "T1105", "parts": ["Command and Control", "Ingress Tool Transfer"]},
                            ]
                        }
                    }
                }
            },
            "floss": {
                "strings": {
                    "static_strings": [{"string": "https://control.example/payload"}],
                    "decoded_strings": [{"string": "CreateRemoteThread"}],
                }
            },
            "die": {"detects": [{"filetype": "PE64", "values": [{"type": "Compiler", "name": "MSVC"}]}]},
            "yara": "Suspicious_Aether sample.bin\nPacked_PE sample.bin\n",
            "ssdeep": 'ssdeep,1.1--blocksize:hash:hash,"filename"\n6144:abc:def,"sample.bin"\n',
        }
        return {"status": "complete", "exit_code": 0, "duration": 0.01, "result": results[name], "stderr": ""}


class AnalysisPipelineTests(unittest.TestCase):
    def test_normalizes_cli_outputs_for_the_frontend(self) -> None:
        raw = {
            name: asyncio.run(_Runner().run(name, Path("sample.bin")))
            for name in ("capa", "floss", "die", "yara", "ssdeep")
        }
        normalized = normalize_tool_results(raw)

        self.assertEqual(normalized["mitre_techniques"][0]["id"], "T1055")
        self.assertEqual(normalized["mitre_techniques"][1]["name"], "Ingress Tool Transfer")
        self.assertEqual(normalized["mitre_techniques"][1]["tactic"], "Command and Control")
        self.assertIn("https://control.example/payload", normalized["strings"])
        self.assertEqual(normalized["iocs"][0]["type"], "url")
        self.assertEqual(normalized["hashes"]["ssdeep"], "6144:abc:def")
        self.assertEqual(normalized["tool_results"]["yara"]["matches"], ["Suspicious_Aether", "Packed_PE"])
        for result in normalized["tool_results"].values():
            self.assertIn("insights", result)
            self.assertNotIn("result", result)

    def test_bounds_raw_cli_previews_sent_to_the_frontend(self) -> None:
        raw = {
            "capa": {
                "status": "complete",
                "result": {"rules": ["C:/Users/analyst/AppData/Local/Temp/private-rules", "x" * 50_000]},
                "stderr": "loaded C:\\Users\\analyst\\private\\rules; " + "progress " * 5_000,
            }
        }

        result = normalize_tool_results(raw)["tool_results"]["capa"]

        self.assertLessEqual(len(result["result_preview"]), 12_000)
        self.assertLessEqual(len(result["stderr"]), 8_000)
        self.assertTrue(result["result_truncated"])
        self.assertTrue(result["result_preview"].startswith('{"rules"'))
        self.assertNotIn("C:/Users", result["result_preview"])
        self.assertNotIn("C:\\Users", result["stderr"])

    def test_generic_capa_and_urls_do_not_create_a_critical_verdict_without_yara(self) -> None:
        attack = [
            {"id": f"T{1000 + index}", "name": f"Technique {index}", "tactic": "Discovery"}
            for index in range(11)
        ]
        raw = {
            "capa": {"status": "complete", "result": {"meta": {"attack": attack}}},
            "floss": {
                "status": "complete",
                "result": {"strings": [{"string": f"https://example.com/{index}"} for index in range(3)]},
            },
        }

        normalized = normalize_tool_results(raw)

        self.assertLess(normalized["threat_score"], 30)
        self.assertEqual(normalized["severity"], "safe")

    def test_runs_available_tools_and_marks_missing_tools(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory, "sample.bin")
            sample.write_bytes(b"harmless fixture")
            events: list[tuple[str, str]] = []

            async def emit(tool: str, state: str) -> None:
                events.append((tool, state))

            result = asyncio.run(analyze_sample(sample, _Registry(), _Runner(), emit))

        self.assertEqual(result["tool_results"]["peframe"]["status"], "unavailable")
        self.assertEqual(result["tool_results"]["capa"]["status"], "complete")
        self.assertIn(("capa", "running"), events)
        self.assertIn(("capa", "complete"), events)
        self.assertIn(("peframe", "unavailable"), events)


if __name__ == "__main__":
    unittest.main()
