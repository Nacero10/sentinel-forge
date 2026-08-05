from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


TOOL_DEFAULTS = {
    "capa": ("CAPA_PATH", "capa", ("--json",)),
    "floss": ("FLOSS_PATH", "floss", ("--json",)),
    "die": ("DIEC_PATH", "diec", ("-j",)),
    "yara": ("YARA_PATH", "yara", ()),
    "peframe": ("PEFRAME_PATH", "peframe", ("--json",)),
    "ssdeep": ("SSDEEP_PATH", "ssdeep", ("-b",)),
}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    executable: Path | None
    arguments: tuple[str, ...]
    timeout_seconds: float

    @property
    def available(self) -> bool:
        return bool(self.executable and self.executable.is_file())


class ToolRegistry:
    def __init__(self, specs: dict[str, ToolSpec]) -> None:
        self.specs = specs

    @classmethod
    def from_environment(cls) -> "ToolRegistry":
        specs: dict[str, ToolSpec] = {}
        default_timeout = float(os.getenv("TOOL_TIMEOUT_SECONDS", "120"))
        yara_rules = os.getenv("YARA_RULES_PATH", "").strip()
        for name, (variable, command, arguments) in TOOL_DEFAULTS.items():
            configured = os.getenv(variable, "").strip()
            discovered = configured or shutil.which(command)
            executable = Path(discovered).expanduser().resolve() if discovered else None
            tool_arguments = arguments
            if name == "yara" and yara_rules:
                tool_arguments = (str(Path(yara_rules).expanduser().resolve()),)
            specs[name] = ToolSpec(
                name=name,
                executable=executable,
                arguments=tool_arguments,
                timeout_seconds=float(os.getenv(f"{name.upper()}_TIMEOUT_SECONDS", str(default_timeout))),
            )
        return cls(specs)

    @classmethod
    def from_mapping(cls, paths: Mapping[str, str]) -> "ToolRegistry":
        specs: dict[str, ToolSpec] = {}
        for name, path in paths.items():
            arguments = TOOL_DEFAULTS.get(name, ("", "", ()))[2]
            specs[name] = ToolSpec(name, Path(path).expanduser().resolve(), arguments, 120)
        return cls(specs)

    def public_status(self) -> dict[str, dict[str, object]]:
        return {
            name: {"available": spec.available, "timeout_seconds": spec.timeout_seconds}
            for name, spec in self.specs.items()
        }


class ToolRunner:
    def __init__(self, registry: ToolRegistry, *, output_limit: int | None = None) -> None:
        self.registry = registry
        self.output_limit = output_limit or int(os.getenv("TOOL_OUTPUT_LIMIT", str(10 * 1024 * 1024)))

    async def run(self, name: str, sample: Path) -> dict[str, object]:
        spec = self.registry.specs.get(name)
        if not spec or not spec.available:
            raise RuntimeError(f"Analysis tool '{name}' is not available")
        sample = sample.resolve(strict=True)
        started = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            str(spec.executable),
            *spec.arguments,
            str(sample),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=getattr(__import__("subprocess"), "CREATE_NO_WINDOW", 0),
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=spec.timeout_seconds)
        except TimeoutError:
            process.kill()
            await process.communicate()
            return {"status": "timeout", "duration": round(time.monotonic() - started, 3)}

        stdout = stdout[: self.output_limit]
        stderr = stderr[: min(self.output_limit, 64 * 1024)]
        text = stdout.decode("utf-8", errors="replace")
        try:
            parsed: object = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            parsed = text
        return {
            "status": "complete" if process.returncode == 0 else "failed",
            "exit_code": process.returncode,
            "duration": round(time.monotonic() - started, 3),
            "result": parsed,
            "stderr": stderr.decode("utf-8", errors="replace"),
            "truncated": len(stdout) >= self.output_limit,
        }
