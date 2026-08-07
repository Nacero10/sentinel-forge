from __future__ import annotations

import unittest

from backend.app.pe_metadata import classify_import, normalize_pe


class _Section:
    Name = b".text\x00\x00\x00"
    SizeOfRawData = 4096
    Misc_VirtualSize = 5000
    VirtualAddress = 4096
    Characteristics = 0xE0000020

    def get_entropy(self) -> float:
        return 7.42


class _Import:
    def __init__(self, name: bytes | None, ordinal: int | None = None) -> None:
        self.name = name
        self.ordinal = ordinal


class _ImportDescriptor:
    dll = b"KERNEL32.dll"
    imports = [_Import(b"VirtualAllocEx"), _Import(b"WriteProcessMemory"), _Import(None, 12)]


class _ExportSymbol:
    name = b"Run"
    ordinal = 1
    address = 8192


class _Exports:
    symbols = [_ExportSymbol()]


class _FileHeader:
    Machine = 0x8664
    TimeDateStamp = 1_700_000_000
    Characteristics = 0x2022


class _OptionalHeader:
    ImageBase = 0x140000000
    AddressOfEntryPoint = 0x1000
    Subsystem = 2
    DllCharacteristics = 0x8160
    SizeOfImage = 32768


class _PE:
    sections = [_Section()]
    DIRECTORY_ENTRY_IMPORT = [_ImportDescriptor()]
    DIRECTORY_ENTRY_EXPORT = _Exports()
    FILE_HEADER = _FileHeader()
    OPTIONAL_HEADER = _OptionalHeader()

    def get_imphash(self) -> str:
        return "deadbeef"

    def get_overlay_data_start_offset(self) -> int:
        return 24000


class PeMetadataTests(unittest.TestCase):
    def test_classifies_high_signal_imports(self) -> None:
        self.assertEqual(classify_import("VirtualAllocEx"), ("process_injection", "high"))
        self.assertEqual(classify_import("WinHttpOpen"), ("network", "high"))
        self.assertEqual(classify_import("CryptEncrypt"), ("crypto", "medium"))
        self.assertEqual(classify_import("GetLastError"), ("general", "low"))

    def test_normalizes_headers_sections_imports_exports_and_overlay(self) -> None:
        result = normalize_pe(_PE(), file_size=29184)

        self.assertEqual(result["pe_headers"]["machine"], "AMD64")
        self.assertEqual(result["pe_headers"]["entry_point"], "0x140001000")
        self.assertEqual(result["hashes"]["imphash"], "deadbeef")
        self.assertTrue(result["sections"][0]["suspicious"])
        self.assertIn("RWX", result["sections"][0]["flags"])
        self.assertEqual(result["imports"][0]["category"], "process_injection")
        self.assertEqual(result["imports"][2]["function"], "ordinal_12")
        self.assertEqual(result["exports"][0]["name"], "Run")
        self.assertEqual(result["overlay"]["size"], 5184)


if __name__ == "__main__":
    unittest.main()
