from __future__ import annotations

import asyncio
import csv
import json
import re
from io import StringIO
from pathlib import Path
from typing import Any, Awaitable, Callable

from .pe_metadata import analyze_pe_file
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


def _capa_capabilities(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, dict) or not isinstance(value.get("rules"), dict):
        return []
    capabilities = []
    for rule_name, rule in value["rules"].items():
        if not isinstance(rule, dict):
            continue
        meta = rule.get("meta") if isinstance(rule.get("meta"), dict) else {}
        raw_matches = rule.get("matches")
        if isinstance(raw_matches, dict):
            match_locations = [str(location) for location in list(raw_matches)[:100]]
            match_count = len(raw_matches)
        elif isinstance(raw_matches, list):
            match_locations = []
            for match in raw_matches[:100]:
                address = match[0] if isinstance(match, list) and match else None
                if isinstance(address, dict) and isinstance(address.get("value"), int):
                    match_locations.append(f"0x{address['value']:X}")
                elif address is not None:
                    match_locations.append(str(address))
            match_count = len(raw_matches)
        else:
            match_locations = []
            match_count = 0
        scopes = meta.get("scopes") if isinstance(meta.get("scopes"), dict) else {}
        capabilities.append(
            {
                "name": str(meta.get("name") or rule_name),
                "namespace": str(meta.get("namespace", "unknown")),
                "scope": str(scopes.get("static") or scopes.get("dynamic") or "unknown"),
                "match_count": match_count,
                "locations": match_locations,
                "authors": [str(item) for item in meta.get("authors", [])[:20]],
                "references": [str(item) for item in meta.get("references", [])[:20]],
                "attack": _capa_techniques({"attack": meta.get("attack", [])}),
                "mbc": meta.get("mbc", [])[:20] if isinstance(meta.get("mbc"), list) else [],
            }
        )
    return capabilities


def _floss_strings(value: Any) -> list[str]:
    strings = []
    for node in _walk(value):
        if isinstance(node, dict) and isinstance(node.get("string"), str):
            text = node["string"].strip()
            if text:
                strings.append(text)
    return _unique(strings)


def _floss_records(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, dict):
        return []
    groups = value.get("strings") if isinstance(value.get("strings"), dict) else value
    records = []
    for group_name, group in groups.items():
        if not isinstance(group, list):
            continue
        category = str(group_name).removesuffix("_strings")
        for item in group:
            if not isinstance(item, dict) or not isinstance(item.get("string"), str):
                continue
            record: dict[str, Any] = {"value": item["string"], "category": category}
            for field in ("encoding", "offset", "address", "decoded_at", "function", "function_va"):
                if field in item and isinstance(item[field], (str, int, float)):
                    record[field] = item[field]
            records.append(record)
    return records


def _yara_details(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, str):
        return [
            {"rule": name, "namespace": "default", "tags": [], "meta": {}, "strings": []}
            for name in _unique(
                [line.split(maxsplit=1)[0] for line in value.splitlines() if line.strip() and not line.startswith("error:")]
            )
        ]
    if not isinstance(value, list):
        return []
    matches = []
    for item in value[:500]:
        if not isinstance(item, dict) or not item.get("rule"):
            continue
        strings = []
        for match in item.get("strings", [])[:100] if isinstance(item.get("strings"), list) else []:
            if not isinstance(match, dict):
                continue
            strings.append(
                {
                    key: (str(match[key])[:512] if key == "data_hex" else match[key])
                    for key in ("identifier", "offset", "length", "data_hex", "xor_key")
                    if key in match
                }
            )
        matches.append(
            {
                "rule": str(item["rule"]),
                "namespace": str(item.get("namespace", "default")),
                "tags": [str(tag) for tag in item.get("tags", [])[:50]],
                "meta": item.get("meta", {}) if isinstance(item.get("meta"), dict) else {},
                "strings": strings,
            }
        )
    return matches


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


def _die_detections(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, dict):
        return []
    detections = []
    suspicious_types = {"packer", "protector", "obfuscator", "cryptor", "encrypter"}
    for detect in value.get("detects", []):
        if not isinstance(detect, dict):
            continue
        for item in detect.get("values", []):
            if not isinstance(item, dict) or not item.get("name"):
                continue
            detection_type = str(item.get("type", "Detection"))
            detections.append(
                {
                    "filetype": str(detect.get("filetype", "unknown")),
                    "type": detection_type,
                    "name": str(item["name"]),
                    "version": str(item.get("version", "")),
                    "info": str(item.get("info", "")),
                    "offset": str(detect.get("offset", "")),
                    "size": str(detect.get("size", "")),
                    "file_part": str(detect.get("parentfilepart", "")),
                    "suspicious": detection_type.casefold() in suspicious_types,
                }
            )
    return detections


def _correlate(
    techniques: list[dict[str, Any]],
    capabilities: list[dict[str, Any]],
    string_records: list[dict[str, Any]],
    detections: list[dict[str, Any]],
    yara_matches: list[dict[str, Any]],
    iocs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    correlations = []
    if any(item["suspicious"] for item in detections):
        correlations.append(
            {
                "type": "packed_or_protected",
                "confidence": 0.8,
                "evidence": ["DIE identified a packer, protector, obfuscator, cryptor, or encrypter"],
            }
        )
    string_values = "\n".join(str(item["value"]) for item in string_records)
    if any(item["id"].startswith("T1055") for item in techniques) and re.search(
        r"CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|NtMapViewOfSection", string_values, re.IGNORECASE
    ):
        correlations.append(
            {
                "type": "process_injection",
                "confidence": 0.9,
                "evidence": ["CAPA mapped Process Injection", "FLOSS recovered a process-injection API name"],
            }
        )
    communication = any(str(item.get("namespace", "")).startswith(("communication", "c2")) for item in capabilities)
    if communication and any(item.get("type") in {"url", "domain", "ipv4", "ipv6"} for item in iocs):
        correlations.append(
            {
                "type": "network_behavior_supported_by_ioc",
                "confidence": 0.85,
                "evidence": ["CAPA identified communication behavior", "FLOSS recovered a network IOC"],
            }
        )
    if yara_matches:
        correlations.append(
            {
                "type": "signature_match",
                "confidence": 0.75,
                "evidence": [f"YARA matched {len(yara_matches)} reviewed rule(s)"],
            }
        )
    return correlations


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
    string_records: list[dict[str, Any]] = []
    techniques: list[dict[str, Any]] = []
    capabilities: list[dict[str, Any]] = []
    detections: list[dict[str, Any]] = []
    yara_matches: list[dict[str, Any]] = []
    limitations: list[str] = []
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
            found_capabilities = _capa_capabilities(result)
            capabilities.extend(found_capabilities)
            insights.extend(
                [
                    f"Identified {len(found_capabilities)} capabilities",
                    f"Mapped {len(found)} unique MITRE ATT&CK techniques",
                ]
            )
            if "packed" in str(enriched.get("stderr", "")).casefold():
                limitations.append("CAPA warned that packing may make static capability results incomplete")
        elif name == "floss" and raw.get("status") == "complete":
            found_strings = _floss_strings(result)
            strings.extend(found_strings)
            found_records = _floss_records(result)
            string_records.extend(found_records)
            categories = sorted({str(item["category"]) for item in found_records})
            insights.append(f"Extracted {len(found_strings)} strings across {len(categories)} categories")
        elif name == "die" and raw.get("status") == "complete":
            insights.extend(_die_insights(result))
            found_detections = _die_detections(result)
            detections.extend(found_detections)
            insights.append(f"Returned {len(found_detections)} compiler, linker, tool, or protection detections")
        elif name == "yara" and raw.get("status") == "complete":
            yara_matches = _yara_details(result)
            enriched["matches"] = [item["rule"] for item in yara_matches]
            insights.append(f"Matched {len(yara_matches)} YARA rules")
        elif name == "ssdeep" and raw.get("status") == "complete":
            fuzzy_hash = _ssdeep_hash(result)
            insights.append("Calculated an SSDeep fuzzy hash" if fuzzy_hash else "SSDeep returned no parseable hash")
        elif name == "peframe" and raw.get("status") == "complete":
            count = len(result) if isinstance(result, dict) else 0
            insights.append(f"Returned {count} PE metadata groups")
        elif raw.get("status") == "unavailable":
            insights.append("Tool is not installed or configured")
            limitations.append(f"{name} was unavailable, so its evidence is absent")
        else:
            insights.append(f"Tool finished with status: {raw.get('status', 'unknown')}")
            limitations.append(f"{name} finished with status {raw.get('status', 'unknown')}")
        enriched["insights"] = insights
        tool_results[name] = enriched

    strings = _unique(strings)
    iocs = [
        {"type": "url", "value": url, "confidence": "high"}
        for url in _unique([match for text in strings for match in URL_PATTERN.findall(text)])
    ]
    techniques = _unique(techniques, key=lambda item: item["id"])
    correlations = _correlate(techniques, capabilities, string_records, detections, yara_matches, iocs)
    # CAPA techniques and embedded URLs are useful triage evidence but common in
    # legitimate software. YARA matches carry more weight because they express
    # an analyst-authored rule. This remains a heuristic, never a verdict.
    score = min(
        100,
        len(techniques) * 2
        + len(yara_matches) * 15
        + len(iocs) * 2
        + sum(8 for item in detections if item["suspicious"])
        + sum(round(float(item["confidence"]) * 10) for item in correlations),
    )
    severity = "critical" if score >= 85 else "malicious" if score >= 65 else "suspicious" if score >= 30 else "safe"
    return {
        "tool_results": tool_results,
        "strings": strings,
        "string_records": string_records,
        "iocs": iocs,
        "ioc_count": len(iocs),
        "mitre_techniques": techniques,
        "capabilities": capabilities,
        "detections": detections,
        "yara_matches": yara_matches,
        "correlations": correlations,
        "limitations": _unique(limitations),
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

    async def inspect_pe() -> tuple[dict[str, Any], str | None]:
        try:
            return await asyncio.to_thread(analyze_pe_file, sample), None
        except Exception as error:
            return {}, type(error).__name__

    pairs, (pe_metadata, pe_error) = await asyncio.gather(
        asyncio.gather(*(execute(name) for name in registry.specs)),
        inspect_pe(),
    )
    normalized = normalize_tool_results(dict(pairs))
    if pe_error:
        normalized["limitations"].append(f"Headless PE metadata parsing failed ({pe_error})")
        return normalized
    normalized["hashes"] = dict(normalized["hashes"]) | dict(pe_metadata.pop("hashes", {}))
    normalized.update(pe_metadata)
    return normalized
