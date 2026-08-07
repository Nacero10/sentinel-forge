from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
                            "name": "inject process",
                            "namespace": "host-interaction/process/inject",
                            "scopes": {"static": "function"},
                            "authors": ["FLARE"],
                            "references": ["https://attack.mitre.org/techniques/T1055/"],
                            "attack": [
                                {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion"},
                                {"id": "T1105", "parts": ["Command and Control", "Ingress Tool Transfer"]},
                            ],
                            "mbc": [{"id": "E1055", "parts": ["Process", "Inject"]}],
                        },
                        "matches": {"0x401000": {"success": True}, "0x402000": {"success": True}},
                    }
                }
            },
            "floss": {
                "strings": {
                    "static_strings": [
                        {"string": "https://control.example/payload", "offset": 512, "encoding": "ASCII"}
                    ],
                    "decoded_strings": [
                        {"string": "CreateRemoteThread", "address": 4198400, "decoded_at": 4199000}
                    ],
                }
            },
            "die": {
                "detects": [
                    {
                        "filetype": "PE64",
                        "offset": "0",
                        "size": "29184",
                        "values": [
                            {"type": "Compiler", "name": "MSVC", "version": "19.36"},
                            {"type": "Packer", "name": "UPX", "version": "4.2", "info": "NRV"},
                        ],
                    }
                ]
            },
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
        self.assertEqual(normalized["capabilities"][0]["namespace"], "host-interaction/process/inject")
        self.assertEqual(normalized["capabilities"][0]["match_count"], 2)
        self.assertEqual(normalized["capabilities"][0]["locations"], ["0x401000", "0x402000"])
        self.assertEqual(normalized["string_records"][0]["category"], "static")
        self.assertEqual(normalized["string_records"][1]["decoded_at"], 4199000)
        self.assertTrue(normalized["detections"][1]["suspicious"])
        self.assertEqual(normalized["detections"][1]["type"], "Packer")
        self.assertIn("packed_or_protected", {item["type"] for item in normalized["correlations"]})
        self.assertIn("process_injection", {item["type"] for item in normalized["correlations"]})
        for result in normalized["tool_results"].values():
            self.assertIn("insights", result)
            self.assertNotIn("result", result)

    def test_preserves_detailed_yara_match_metadata_when_adapter_returns_structured_json(self) -> None:
        raw = {
            "yara": {
                "status": "complete",
                "result": [
                    {
                        "rule": "AetherDesk_Config",
                        "namespace": "soc",
                        "tags": ["rat", "high-confidence"],
                        "meta": {"family": "AetherDesk", "severity": 90},
                        "strings": [
                            {"identifier": "$config", "offset": 4096, "length": 8, "data_hex": "414554484552"}
                        ],
                    }
                ],
            }
        }

        normalized = normalize_tool_results(raw)

        match = normalized["yara_matches"][0]
        self.assertEqual(match["rule"], "AetherDesk_Config")
        self.assertEqual(match["namespace"], "soc")
        self.assertEqual(match["meta"]["family"], "AetherDesk")
        self.assertEqual(match["strings"][0]["offset"], 4096)
        self.assertEqual(normalized["tool_results"]["yara"]["matches"], ["AetherDesk_Config"])

    def test_extracts_locations_from_capa_9_list_shaped_matches(self) -> None:
        raw = {
            "capa": {
                "status": "complete",
                "result": {
                    "rules": {
                        "resolve DNS": {
                            "meta": {
                                "name": "resolve DNS",
                                "namespace": "communication/dns",
                                "scopes": {"static": "function"},
                            },
                            "matches": [
                                [
                                    {"type": "absolute", "value": 0x140001000},
                                    {"success": True, "locations": []},
                                ],
                                [
                                    {"type": "absolute", "value": 0x140002000},
                                    {"success": True, "locations": []},
                                ],
                            ],
                        }
                    }
                },
            }
        }

        capability = normalize_tool_results(raw)["capabilities"][0]

        self.assertEqual(capability["match_count"], 2)
        self.assertEqual(capability["locations"], ["0x140001000", "0x140002000"])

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

    def test_merges_headless_pe_metadata_with_parallel_tool_results(self) -> None:
        metadata = {
            "entropy": 7.1,
            "hashes": {"imphash": "deadbeef"},
            "imports": [{"library": "KERNEL32.dll", "function": "VirtualAllocEx", "category": "process_injection", "risk": "high"}],
            "exports": [],
            "sections": [{"name": ".text", "size": 1, "entropy": 7.1, "flags": "RWX", "suspicious": True}],
            "pe_headers": {"machine": "AMD64"},
            "overlay": {"present": False, "offset": None, "size": 0},
        }
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory, "sample.bin")
            sample.write_bytes(b"harmless fixture")

            async def emit(tool: str, state: str) -> None:
                return None

            with patch("backend.app.analysis_pipeline.analyze_pe_file", return_value=metadata):
                result = asyncio.run(analyze_sample(sample, _Registry(), _Runner(), emit))

        self.assertEqual(result["entropy"], 7.1)
        self.assertEqual(result["hashes"]["imphash"], "deadbeef")
        self.assertEqual(result["imports"][0]["function"], "VirtualAllocEx")
        self.assertEqual(result["pe_headers"]["machine"], "AMD64")


if __name__ == "__main__":
    unittest.main()
