from __future__ import annotations

import math
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


MACHINES = {0x14C: "I386", 0x8664: "AMD64", 0x1C0: "ARM", 0xAA64: "ARM64"}
SUBSYSTEMS = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console",
    9: "Windows CE GUI",
    10: "EFI Application",
    14: "Xbox",
}
IMPORT_PATTERNS = (
    ("process_injection", "high", ("virtualallocex", "writeprocessmemory", "createremotethread", "ntmapviewofsection", "queueuserapc")),
    ("network", "high", ("winhttp", "wininet", "internetopen", "wsastartup", "connect", "send", "recv", "dnsquery")),
    ("persistence", "high", ("createservice", "regsetvalue", "schtasks", "setwindowshookex")),
    ("anti_analysis", "high", ("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "gettickcount")),
    ("crypto", "medium", ("cryptencrypt", "cryptdecrypt", "bcrypt", "cryptacquirecontext")),
    ("process", "medium", ("createprocess", "shellexecute", "winexec", "openprocess", "terminatethread")),
    ("filesystem", "medium", ("createfile", "writefile", "deletefile", "movefile", "findfirstfile")),
)


def classify_import(function: str) -> tuple[str, str]:
    lowered = function.casefold()
    for category, risk, patterns in IMPORT_PATTERNS:
        if any(pattern in lowered for pattern in patterns):
            return category, risk
    return "general", "low"


def _decode(value: bytes | str | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    return str(value or "")


def _section_flags(characteristics: int) -> str:
    letters = ""
    if characteristics & 0x40000000:
        letters += "R"
    if characteristics & 0x80000000:
        letters += "W"
    if characteristics & 0x20000000:
        letters += "X"
    return letters or "-"


def _timestamp(value: int) -> str | None:
    try:
        return datetime.fromtimestamp(value, UTC).isoformat() if value else None
    except (OSError, OverflowError, ValueError):
        return None


def normalize_pe(pe: Any, *, file_size: int) -> dict[str, Any]:
    optional = pe.OPTIONAL_HEADER
    image_base = int(optional.ImageBase)
    entry_rva = int(optional.AddressOfEntryPoint)
    dll_characteristics = int(optional.DllCharacteristics)
    sections = []
    for section in list(getattr(pe, "sections", []))[:256]:
        entropy = round(float(section.get_entropy()), 3)
        flags = _section_flags(int(section.Characteristics))
        sections.append(
            {
                "name": _decode(section.Name),
                "size": int(section.SizeOfRawData),
                "virtual_size": int(section.Misc_VirtualSize),
                "virtual_address": f"0x{image_base + int(section.VirtualAddress):X}",
                "entropy": entropy,
                "flags": flags,
                "suspicious": entropy >= 7.2 or ("W" in flags and "X" in flags),
            }
        )

    imports = []
    for descriptor in list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))[:512]:
        library = _decode(descriptor.dll)
        for imported in list(descriptor.imports)[:4096]:
            function = _decode(imported.name) if imported.name else f"ordinal_{imported.ordinal}"
            category, risk = classify_import(function)
            imports.append({"library": library, "function": function, "category": category, "risk": risk})

    exports = []
    export_directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    for symbol in list(getattr(export_directory, "symbols", []))[:2048]:
        exports.append(
            {
                "name": _decode(symbol.name) if symbol.name else f"ordinal_{symbol.ordinal}",
                "ordinal": int(symbol.ordinal),
                "address": f"0x{image_base + int(symbol.address):X}",
            }
        )

    overlay_offset = pe.get_overlay_data_start_offset()
    overlay = {
        "present": overlay_offset is not None and int(overlay_offset) < file_size,
        "offset": int(overlay_offset) if overlay_offset is not None else None,
        "size": max(0, file_size - int(overlay_offset)) if overlay_offset is not None else 0,
    }
    return {
        "pe_headers": {
            "machine": MACHINES.get(int(pe.FILE_HEADER.Machine), f"0x{int(pe.FILE_HEADER.Machine):X}"),
            "compile_timestamp": _timestamp(int(pe.FILE_HEADER.TimeDateStamp)),
            "image_base": f"0x{image_base:X}",
            "entry_point": f"0x{image_base + entry_rva:X}",
            "subsystem": SUBSYSTEMS.get(int(optional.Subsystem), str(optional.Subsystem)),
            "size_of_image": int(optional.SizeOfImage),
            "characteristics": f"0x{int(pe.FILE_HEADER.Characteristics):X}",
            "mitigations": {
                "aslr": bool(dll_characteristics & 0x40),
                "dep": bool(dll_characteristics & 0x100),
                "control_flow_guard": bool(dll_characteristics & 0x4000),
                "high_entropy_va": bool(dll_characteristics & 0x20),
            },
        },
        "hashes": {"imphash": str(pe.get_imphash())} if pe.get_imphash() else {},
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "overlay": overlay,
    }


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def analyze_pe_file(path: Path) -> dict[str, Any]:
    import pefile

    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=False)
    try:
        pe.parse_data_directories()
        normalized = normalize_pe(pe, file_size=len(data))
        normalized["entropy"] = round(_entropy(data), 3)
        return normalized
    finally:
        pe.close()
