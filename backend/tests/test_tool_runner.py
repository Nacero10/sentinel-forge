from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

from backend.app.tool_runner import ToolRegistry, ToolRunner
import backend.app.tool_runner as tool_runner_module


class _Process:
    def __init__(self, stdout: bytes = b"ok", stderr: bytes = b"", returncode: int = 0) -> None:
        self._result = (stdout, stderr)
        self.returncode = returncode
        self.kill = AsyncMock()

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._result


class ToolRunnerTests(unittest.TestCase):
    def test_discovers_tools_from_the_standard_local_app_data_install(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory, "SentinelForge", "tools", "capa", "capa.exe")
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"fixture")
            with patch.dict(os.environ, {"LOCALAPPDATA": directory, "CAPA_PATH": ""}, clear=False), patch(
                "backend.app.tool_runner.shutil.which", return_value=None
            ):
                registry = ToolRegistry.from_environment()
            self.assertEqual(registry.specs["capa"].executable, executable.resolve())
            self.assertTrue(registry.specs["capa"].available)

    def test_registry_uses_environment_paths_and_reports_missing_tools(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capa = Path(directory, "capa.exe")
            capa.touch()
            with patch.dict(os.environ, {"CAPA_PATH": str(capa), "FLOSS_PATH": str(Path(directory, "missing.exe"))}, clear=False):
                registry = ToolRegistry.from_environment()
                self.assertTrue(registry.specs["capa"].available)
                self.assertFalse(registry.specs["floss"].available)
                self.assertNotIn(str(Path.home()), registry.public_status()["floss"].get("path", ""))

    def test_runner_passes_sample_as_an_argument_without_a_shell(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory, "capa.exe")
            sample = Path(directory, "sample & whoami.exe")
            executable.touch()
            sample.touch()
            registry = ToolRegistry.from_mapping({"capa": str(executable)})
            process = _Process(stdout=b'{"rules": []}')

            with patch("backend.app.tool_runner.asyncio.create_subprocess_exec", new=AsyncMock(return_value=process)) as create:
                result = asyncio.run(ToolRunner(registry).run("capa", sample))

        self.assertEqual(result["status"], "complete")
        args = create.await_args.args
        self.assertEqual(args[0], str(executable.resolve()))
        self.assertEqual(args[-1], str(sample.resolve()))
        self.assertNotIn("shell", create.await_args.kwargs)

    def test_runner_refuses_missing_executable(self) -> None:
        registry = ToolRegistry.from_mapping({"capa": "Z:\\missing\\capa.exe"})
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory, "sample.exe")
            sample.touch()
            with self.assertRaisesRegex(RuntimeError, "not available"):
                asyncio.run(ToolRunner(registry).run("capa", sample))

    def test_peframe_uses_its_documented_json_flag(self) -> None:
        registry = ToolRegistry.from_mapping({"peframe": "C:\\Tools\\peframe.exe"})
        self.assertEqual(registry.specs["peframe"].arguments, ("-j",))

    def test_yara_requires_a_rule_file_not_a_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            yara = Path(directory, "yara.exe")
            yara.touch()
            with patch.dict(os.environ, {"YARA_PATH": str(yara), "YARA_RULES_PATH": directory}, clear=False):
                registry = ToolRegistry.from_environment()

        self.assertFalse(registry.specs["yara"].available)
        self.assertIn("rule file", registry.public_status()["yara"]["reason"])

    def test_registry_prefers_isolated_yara_python_adapter_for_structured_results(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            yara = Path(directory, "yara.exe")
            rules = Path(directory, "rules.yar")
            yara.touch()
            rules.write_text("rule smoke { condition: true }")
            with patch.dict(os.environ, {"YARA_PATH": str(yara), "YARA_RULES_PATH": str(rules)}, clear=False), patch(
                "backend.app.tool_runner.importlib.util.find_spec", return_value=object()
            ):
                registry = ToolRegistry.from_environment()

        spec = registry.specs["yara"]
        self.assertEqual(spec.executable, Path(sys.executable).resolve())
        self.assertEqual(spec.arguments[:2], ("-m", "backend.app.yara_worker"))

    def test_registry_automatically_uses_bundled_yara_rules(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            yara = Path(directory, "yara.exe")
            rules = Path(directory, "sentinel-static.yar")
            yara.touch()
            rules.write_text("rule smoke { condition: true }")
            with patch.dict(os.environ, {"YARA_PATH": str(yara), "YARA_RULES_PATH": ""}, clear=False), patch.object(
                tool_runner_module, "BUNDLED_YARA_RULES", rules
            ), patch("backend.app.tool_runner.importlib.util.find_spec", return_value=object()):
                registry = ToolRegistry.from_environment()

        self.assertTrue(registry.specs["yara"].available)
        self.assertIn(str(rules.resolve()), registry.specs["yara"].arguments)

    def test_runner_redacts_internal_sample_paths_from_cli_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory, "capa.exe")
            sample = Path(directory, "private", "sample.bin")
            executable.touch()
            sample.parent.mkdir()
            sample.touch()
            registry = ToolRegistry.from_mapping({"capa": str(executable)})
            process = _Process(stdout=json.dumps({"path": str(sample)}).encode(), stderr=f"failed on {sample}".encode())
            with patch("backend.app.tool_runner.asyncio.create_subprocess_exec", new=AsyncMock(return_value=process)):
                result = asyncio.run(ToolRunner(registry).run("capa", sample))

        self.assertNotIn(str(sample), str(result))
        self.assertEqual(result["result"]["path"], "[sample]")


if __name__ == "__main__":
    unittest.main()
