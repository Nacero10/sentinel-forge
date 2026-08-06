from __future__ import annotations

from copy import deepcopy
from collections import Counter
from datetime import UTC, datetime, timedelta
from threading import RLock
from pathlib import Path
from typing import Any


def _iso(hours_ago: int) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat()


def _detail(
    analysis_id: str,
    filename: str,
    score: int,
    severity: str,
    hours_ago: int,
    iocs: list[dict[str, str]],
    techniques: list[dict[str, Any]],
    uploader: str,
) -> dict[str, Any]:
    sha = (analysis_id.replace("-", "") * 16)[:64]
    return {
        "id": analysis_id,
        "filename": filename,
        "file_type": "PE32+ executable",
        "size": 438_272 + hours_ago * 1024,
        "entropy": 7.42 if score > 70 else 5.86,
        "threat_score": score,
        "severity": severity,
        "status": "complete",
        "submitted_at": _iso(hours_ago),
        "completed_at": _iso(max(0, hours_ago - 1)),
        "analysis_time": 62.4 + hours_ago,
        "ioc_count": len(iocs),
        "uploader": uploader,
        "hashes": {
            "md5": sha[:32],
            "sha1": sha[:40],
            "sha256": sha,
            "ssdeep": f"6144:{sha[:18]}:{sha[20:34]}",
        },
        "iocs": iocs,
        "mitre_techniques": techniques,
        "tool_results": {
            "capa": {"status": "complete", "findings": len(techniques), "duration": 31.8},
            "die": {"status": "complete", "packer": "UPX 4.x" if score > 70 else "None", "duration": 2.7},
            "yara": {"status": "complete", "matches": 4 if score > 70 else 0, "duration": 2.2},
            "floss": {"status": "complete", "strings": 2481, "decoded": 37, "duration": 8.4},
            "peframe": {"status": "complete", "anomalies": 8 if score > 70 else 2, "duration": 4.1},
            "ssdeep": {"status": "complete", "matches": 3 if score > 70 else 0, "duration": 1.2},
        },
        "strings": [
            "https://cdn-update.example/payload",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "CreateRemoteThread",
            "WinHttpOpenRequest",
            "Global\\sync_worker_42",
            "This program cannot be run in DOS mode",
        ],
        "imports": [
            {"library": "KERNEL32.dll", "function": "CreateRemoteThread", "category": "injection", "risk": "high"},
            {"library": "WINHTTP.dll", "function": "WinHttpOpenRequest", "category": "network", "risk": "high"},
            {"library": "ADVAPI32.dll", "function": "CryptAcquireContextW", "category": "crypto", "risk": "medium"},
            {"library": "KERNEL32.dll", "function": "VirtualAllocEx", "category": "injection", "risk": "high"},
        ],
        "exports": [{"name": "StartService", "ordinal": 1}, {"name": "UpdateWorker", "ordinal": 2}],
        "sections": [
            {"name": ".text", "size": 184_320, "entropy": 6.72, "flags": "R-X", "suspicious": False},
            {"name": ".rdata", "size": 64_512, "entropy": 5.13, "flags": "R--", "suspicious": False},
            {"name": ".data", "size": 24_576, "entropy": 3.94, "flags": "RW-", "suspicious": False},
            {"name": ".upx1", "size": 151_552, "entropy": 7.91, "flags": "RWX", "suspicious": True},
        ],
    }


SEED_ANALYSES = [
    _detail(
        "an-001",
        "invoice_update.exe",
        94,
        "critical",
        1,
        [
            {"type": "ip", "value": "198.51.100.42", "confidence": "high"},
            {"type": "domain", "value": "cdn-update.example", "confidence": "high"},
            {"type": "url", "value": "https://cdn-update.example/payload", "confidence": "high"},
            {"type": "registry", "value": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "confidence": "medium"},
            {"type": "mutex", "value": "Global\\sync_worker_42", "confidence": "medium"},
        ],
        [
            {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion", "confidence": 0.96},
            {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control", "confidence": 0.88},
            {"id": "T1547.001", "name": "Registry Run Keys", "tactic": "Persistence", "confidence": 0.81},
        ],
        "Demo Operator",
    ),
    _detail(
        "an-002",
        "chrome_patch.dll",
        78,
        "malicious",
        5,
        [
            {"type": "ip", "value": "198.51.100.42", "confidence": "medium"},
            {"type": "domain", "value": "telemetry-sync.example", "confidence": "high"},
        ],
        [
            {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion", "confidence": 0.84},
            {"id": "T1082", "name": "System Information Discovery", "tactic": "Discovery", "confidence": 0.72},
        ],
        "S. Benali",
    ),
    _detail(
        "an-003",
        "document_viewer.exe",
        47,
        "suspicious",
        11,
        [{"type": "domain", "value": "metrics.example", "confidence": "low"}],
        [{"id": "T1082", "name": "System Information Discovery", "tactic": "Discovery", "confidence": 0.58}],
        "A. Mansouri",
    ),
    _detail("an-004", "signed_helper.exe", 12, "safe", 26, [], [], "N. Alaoui"),
]


class AnalysisStore:
    def __init__(self) -> None:
        self._lock = RLock()
        self._analyses = {item["id"]: item for item in deepcopy(SEED_ANALYSES)}
        self._batches: dict[str, list[str]] = {}
        self._batch_state: dict[str, str] = {}
        self._progress: dict[str, list[dict[str, Any]]] = {}
        self._sample_paths: dict[str, Path] = {}

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(deepcopy(list(self._analyses.values())), key=lambda item: item["submitted_at"], reverse=True)

    def get(self, analysis_id: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._analyses.get(analysis_id)
            return deepcopy(item) if item else None

    def add(self, item: dict[str, Any]) -> None:
        with self._lock:
            self._analyses[item["id"]] = deepcopy(item)

    def set_sample_path(self, analysis_id: str, path: Path) -> None:
        with self._lock:
            if analysis_id not in self._analyses:
                raise KeyError(analysis_id)
            self._sample_paths[analysis_id] = path

    def sample_path(self, analysis_id: str) -> Path | None:
        with self._lock:
            return self._sample_paths.get(analysis_id)

    def clear_sample_path(self, analysis_id: str) -> None:
        with self._lock:
            self._sample_paths.pop(analysis_id, None)

    def create_batch(self, batch_id: str, analysis_ids: list[str]) -> None:
        with self._lock:
            self._batches[batch_id] = analysis_ids
            self._batch_state[batch_id] = "running"
            self._progress[batch_id] = []

    def batch(self, batch_id: str) -> list[str] | None:
        with self._lock:
            value = self._batches.get(batch_id)
            return list(value) if value is not None else None

    def set_batch_state(self, batch_id: str, state: str) -> bool:
        with self._lock:
            if batch_id not in self._batches:
                return False
            self._batch_state[batch_id] = state
            return True

    def batch_state(self, batch_id: str) -> str:
        with self._lock:
            return self._batch_state.get(batch_id, "running")

    def reorder(self, batch_id: str, ids: list[str]) -> bool:
        with self._lock:
            current = self._batches.get(batch_id)
            if current is None or Counter(current) != Counter(ids):
                return False
            self._batches[batch_id] = list(ids)
            return True

    def update(self, analysis_id: str, **changes: Any) -> bool:
        with self._lock:
            item = self._analyses.get(analysis_id)
            if item is None:
                return False
            item.update(deepcopy(changes))
            return True

    def add_progress(self, batch_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            self._progress.setdefault(batch_id, []).append(deepcopy(event))

    def progress_since(self, batch_id: str, index: int) -> list[dict[str, Any]]:
        with self._lock:
            return deepcopy(self._progress.get(batch_id, [])[index:])


store = AnalysisStore()
