from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from backend.app.tool_runner import ToolRegistry, ToolRunner


class _Process:
    def __init__(self, stdout: bytes = b"ok", stderr: bytes = b"", returncode: int = 0) -> None:
        self._result = (stdout, stderr)
        self.returncode = returncode
        self.kill = AsyncMock()

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._result


class ToolRunnerTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
