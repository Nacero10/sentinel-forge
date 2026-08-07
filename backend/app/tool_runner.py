from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


TOOL_DEFAULTS = {
    "capa": ("CAPA_PATH", "capa", ("--json",)),
    "floss": ("FLOSS_PATH", "floss", ("--json",)),
    "die": ("DIEC_PATH", "diec", ("-j",)),
    "yara": ("YARA_PATH", "yara", ()),
    "peframe": ("PEFRAME_PATH", "peframe", ("-j",)),
    "ssdeep": ("SSDEEP_PATH", "ssdeep", ("-b",)),
}
BUNDLED_YARA_RULES = Path(__file__).resolve().parents[2] / "rules" / "sentinel-static.yar"
LOCAL_TOOL_PATTERNS = {
    "capa": ("capa/capa.exe", "capa/**/capa.exe"),
    "floss": ("floss/floss.exe", "floss/**/floss.exe"),
    "die": ("die/diec.exe", "die/**/diec.exe"),
    "yara": ("yara/yara.exe", "yara/yara64.exe", "yara/**/yara.exe", "yara/**/yara64.exe"),
    "ssdeep": ("ssdeep/ssdeep.exe", "ssdeep/**/ssdeep.exe"),
}


def _discover_local_install(name: str) -> str | None:
    local_app_data = os.getenv("LOCALAPPDATA", "").strip()
    if not local_app_data:
        return None
    root = Path(local_app_data) / "SentinelForge" / "tools"
    for pattern in LOCAL_TOOL_PATTERNS.get(name, ()):
        match = next((path for path in root.glob(pattern) if path.is_file()), None)
        if match:
            return str(match)
    return None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    executable: Path | None
    arguments: tuple[str, ...]
    timeout_seconds: float
    configuration_error: str | None = None

    @property
    def available(self) -> bool:
        return bool(self.executable and self.executable.is_file() and not self.configuration_error)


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
            discovered = configured or shutil.which(command) or _discover_local_install(name)
            executable = Path(discovered).expanduser().resolve() if discovered else None
            tool_arguments = arguments
            configuration_error = None
            if name == "yara":
                rules_path = Path(yara_rules).expanduser().resolve() if yara_rules else BUNDLED_YARA_RULES.resolve()
                if rules_path.is_file():
                    if importlib.util.find_spec("yara") is not None:
                        executable = Path(sys.executable).resolve()
                        tool_arguments = ("-m", "backend.app.yara_worker", str(rules_path))
                    else:
                        tool_arguments = (str(rules_path),)
                else:
                    configuration_error = "YARA_RULES_PATH must point to an existing rule file"
            specs[name] = ToolSpec(
                name=name,
                executable=executable,
                arguments=tool_arguments,
                timeout_seconds=float(os.getenv(f"{name.upper()}_TIMEOUT_SECONDS", str(default_timeout))),
                configuration_error=configuration_error,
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
        status = {}
        for name, spec in self.specs.items():
            item: dict[str, object] = {"available": spec.available, "timeout_seconds": spec.timeout_seconds}
            if spec.configuration_error:
                item["reason"] = spec.configuration_error
            elif not spec.available:
                item["reason"] = "Executable not found"
            status[name] = item
        return status


def _redact_sample_path(value: object, sample: Path) -> object:
    if isinstance(value, str):
        return value.replace(str(sample), "[sample]").replace(sample.as_posix(), "[sample]")
    if isinstance(value, list):
        return [_redact_sample_path(item, sample) for item in value]
    if isinstance(value, dict):
        return {key: _redact_sample_path(item, sample) for key, item in value.items()}
    return value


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

        stdout_length = len(stdout)
        stdout = stdout[: self.output_limit]
        stderr = stderr[: min(self.output_limit, 64 * 1024)]
        text = stdout.decode("utf-8", errors="replace")
        try:
            parsed: object = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            parsed = text
        parsed = _redact_sample_path(parsed, sample)
        stderr_text = str(_redact_sample_path(stderr.decode("utf-8", errors="replace"), sample))
        return {
            "status": "complete" if process.returncode == 0 else "failed",
            "exit_code": process.returncode,
            "duration": round(time.monotonic() - started, 3),
            "result": parsed,
            "stderr": stderr_text,
            "truncated": stdout_length > self.output_limit,
        }
