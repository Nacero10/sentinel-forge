from __future__ import annotations

import asyncio
import csv
import json
import re
from io import StringIO
from pathlib import Path
from typing import Any, Awaitable, Callable

from .tool_runner import ToolRegistry, ToolRunner


ProgressCallback = Callable[[str, str], Awaitable[None]]
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
WINDOWS_PATH_PATTERN = re.compile(r"(?i)(?:[a-z]:[\\/])[^\"\r\n,;]+")
UNC_PATH_PATTERN = re.compile(r"\\\\[^\\\s\";,]+\\[^\"\r\n,;]+")
RESULT_PREVIEW_LIMIT = 12_000
STDERR_PREVIEW_LIMIT = 8_000


def _unique(values: list[Any], key: Callable[[Any], Any] = lambda value: value) -> list[Any]:
    seen: set[Any] = set()
    output = []
    for value in values:
        identity = key(value)
        if identity not in seen:
            seen.add(identity)
            output.append(value)
    return output


def _walk(value: Any):
    yield value
    if isinstance(value, dict):
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def _capa_techniques(value: Any) -> list[dict[str, Any]]:
    techniques: list[dict[str, Any]] = []
    for node in _walk(value):
        if not isinstance(node, dict):
            continue
        attack = node.get("attack")
        if not isinstance(attack, list):
            continue
        for item in attack:
            if isinstance(item, dict) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", str(item.get("id", ""))):
                parts = item.get("parts") if isinstance(item.get("parts"), list) else []
                tactic = item.get("tactic") or (parts[0] if parts else "Unknown")
                name = item.get("name") or (parts[-1] if len(parts) > 1 else "Unknown technique")
                techniques.append(
                    {
                        "id": str(item["id"]),
                        "name": str(name),
                        "tactic": str(tactic),
                        "confidence": 0.8,
                    }
                )
    return _unique(techniques, key=lambda item: item["id"])


def _floss_strings(value: Any) -> list[str]:
    strings = []
    for node in _walk(value):
        if isinstance(node, dict) and isinstance(node.get("string"), str):
            text = node["string"].strip()
            if text:
                strings.append(text)
    return _unique(strings)


def _yara_matches(value: Any) -> list[str]:
    if not isinstance(value, str):
        return []
    return _unique(
        [line.split(maxsplit=1)[0] for line in value.splitlines() if line.strip() and not line.startswith("error:")]
    )


def _ssdeep_hash(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    rows = list(csv.reader(StringIO(value)))
    for row in rows:
        if row and re.fullmatch(r"\d+:[^:]+:.+", row[0]):
            return row[0]
    return None


def _die_insights(value: Any) -> list[str]:
    insights = []
    if isinstance(value, dict):
        for detect in value.get("detects", []):
            if not isinstance(detect, dict):
                continue
            if detect.get("filetype"):
                insights.append(f"File type: {detect['filetype']}")
            for item in detect.get("values", []):
                if isinstance(item, dict) and item.get("name"):
                    label = item.get("type", "Detection")
                    version = f" {item['version']}" if item.get("version") else ""
                    insights.append(f"{label}: {item['name']}{version}")
    return _unique(insights)


def _result_preview(value: Any) -> tuple[str, bool]:
    if isinstance(value, str):
        rendered = value
    else:
        rendered = json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))
    sanitized = WINDOWS_PATH_PATTERN.sub("[local-path]", rendered)
    sanitized = UNC_PATH_PATTERN.sub("[local-path]", sanitized)
    return sanitized[:RESULT_PREVIEW_LIMIT], len(sanitized) > RESULT_PREVIEW_LIMIT


def normalize_tool_results(raw_results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    tool_results: dict[str, dict[str, Any]] = {}
    strings: list[str] = []
    techniques: list[dict[str, Any]] = []
    yara_matches: list[str] = []
    fuzzy_hash: str | None = None

    for name, raw in raw_results.items():
        result = raw.get("result")
        preview, preview_truncated = _result_preview(result)
        enriched = {key: value for key, value in raw.items() if key != "result"}
        stderr = WINDOWS_PATH_PATTERN.sub("[local-path]", str(enriched.get("stderr", "")))
        stderr = UNC_PATH_PATTERN.sub("[local-path]", stderr)
        enriched["stderr"] = stderr[:STDERR_PREVIEW_LIMIT]
        enriched["result_preview"] = preview
        enriched["result_truncated"] = bool(raw.get("truncated")) or preview_truncated
        insights: list[str] = []
        if name == "capa" and raw.get("status") == "complete":
            found = _capa_techniques(result)
            techniques.extend(found)
            insights.append(f"Mapped {len(found)} unique MITRE ATT&CK techniques")
        elif name == "floss" and raw.get("status") == "complete":
            found_strings = _floss_strings(result)
            strings.extend(found_strings)
            insights.append(f"Extracted {len(found_strings)} static or decoded strings")
        elif name == "die" and raw.get("status") == "complete":
            insights.extend(_die_insights(result))
        elif name == "yara" and raw.get("status") == "complete":
            yara_matches = _yara_matches(result)
            enriched["matches"] = yara_matches
            insights.append(f"Matched {len(yara_matches)} YARA rules")
        elif name == "ssdeep" and raw.get("status") == "complete":
            fuzzy_hash = _ssdeep_hash(result)
            insights.append("Calculated an SSDeep fuzzy hash" if fuzzy_hash else "SSDeep returned no parseable hash")
        elif name == "peframe" and raw.get("status") == "complete":
            count = len(result) if isinstance(result, dict) else 0
            insights.append(f"Returned {count} PE metadata groups")
        elif raw.get("status") == "unavailable":
            insights.append("Tool is not installed or configured")
        else:
            insights.append(f"Tool finished with status: {raw.get('status', 'unknown')}")
        enriched["insights"] = insights
        tool_results[name] = enriched

    strings = _unique(strings)
    iocs = [
        {"type": "url", "value": url, "confidence": "high"}
        for url in _unique([match for text in strings for match in URL_PATTERN.findall(text)])
    ]
    techniques = _unique(techniques, key=lambda item: item["id"])
    # CAPA techniques and embedded URLs are useful triage evidence but common in
    # legitimate software. YARA matches carry more weight because they express
    # an analyst-authored rule. This remains a heuristic, never a verdict.
    score = min(100, len(techniques) * 2 + len(yara_matches) * 15 + len(iocs) * 2)
    severity = "critical" if score >= 85 else "malicious" if score >= 65 else "suspicious" if score >= 30 else "safe"
    return {
        "tool_results": tool_results,
        "strings": strings,
        "iocs": iocs,
        "ioc_count": len(iocs),
        "mitre_techniques": techniques,
        "hashes": {"ssdeep": fuzzy_hash} if fuzzy_hash else {},
        "threat_score": score,
        "severity": severity,
    }


async def analyze_sample(
    sample: Path,
    registry: ToolRegistry,
    runner: ToolRunner,
    emit: ProgressCallback,
) -> dict[str, Any]:
    async def execute(name: str) -> tuple[str, dict[str, Any]]:
        spec = registry.specs[name]
        if not spec.available:
            await emit(name, "unavailable")
            return name, {"status": "unavailable", "result": None, "stderr": ""}
        await emit(name, "running")
        try:
            result = await runner.run(name, sample)
        except Exception as error:
            result = {"status": "failed", "result": None, "stderr": str(error)}
        await emit(name, str(result["status"]))
        return name, result

    pairs = await asyncio.gather(*(execute(name) for name in registry.specs))
    return normalize_tool_results(dict(pairs))
