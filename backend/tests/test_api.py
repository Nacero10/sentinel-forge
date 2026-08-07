from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app.main import app
import backend.app.main as main_module


def pe_bytes() -> bytes:
    payload = bytearray(256)
    payload[0:2] = b"MZ"
    payload[0x3C:0x40] = (128).to_bytes(4, "little")
    payload[128:132] = b"PE\0\0"
    return bytes(payload)


class ThreatApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._client_context = TestClient(app)
        self.client = self._client_context.__enter__()

    def tearDown(self) -> None:
        self._client_context.__exit__(None, None, None)

    def test_dashboard_and_paginated_analyses_contract(self) -> None:
        session = self.client.post("/api/v1/session", json={"access_token": "development-token"})
        self.assertEqual(session.status_code, 200)
        stats = self.client.get("/api/v1/dashboard/stats")
        self.assertEqual(stats.status_code, 200)
        self.assertIn("total_samples", stats.json()["data"])

        analyses = self.client.get(
            "/api/v1/analyses",
            params={"page": 1, "per_page": 2, "severity": "malicious"},
        )
        self.assertEqual(analyses.status_code, 200)
        self.assertLessEqual(len(analyses.json()["data"]), 2)
        self.assertIn("total_pages", analyses.json()["meta"])

    def test_batch_upload_rejects_non_pe_without_exposing_paths(self) -> None:
        response = self.client.post(
            "/api/v1/batch-upload",
            files={"files": ("notes.txt", io.BytesIO(b"not a PE"), "text/plain")},
        )
        self.assertEqual(response.status_code, 422)
        body = response.json()
        self.assertEqual(body["error"]["code"], "invalid_pe")
        self.assertNotIn("\\", str(body))

    def test_batch_upload_accepts_multiple_pe_files(self) -> None:
        files = [
            ("files", ("one.exe", io.BytesIO(pe_bytes()), "application/octet-stream")),
            ("files", ("two.dll", io.BytesIO(pe_bytes()), "application/octet-stream")),
        ]
        response = self.client.post("/api/v1/batch-upload", files=files)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(len(response.json()["data"]["analyses"]), 2)

    def test_hunt_and_compare_return_pivotable_data(self) -> None:
        hunt = self.client.post(
            "/api/v1/hunt",
            json={"query": 'ioc:"198.51.100.42"', "limit": 20},
        )
        self.assertEqual(hunt.status_code, 200)
        self.assertGreaterEqual(len(hunt.json()["data"]), 1)

        compare = self.client.get("/api/v1/compare", params={"ids": "an-001,an-002"})
        self.assertEqual(compare.status_code, 200)
        self.assertIn("shared_iocs", compare.json()["data"])

    def test_report_format_is_whitelisted(self) -> None:
        response = self.client.get("/api/v1/analysis/an-001/report?format=exe")
        self.assertEqual(response.status_code, 422)

    def test_detail_reports_and_missing_resources(self) -> None:
        health = self.client.get("/health").json()
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(health["analysis_mode"], "simulated")
        detail = self.client.get("/api/v1/analysis/an-001")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("sha256", detail.json()["data"]["hashes"])
        self.assertEqual(self.client.get("/api/v1/analysis/does-not-exist").status_code, 404)

        for report_format, media_type in (
            ("json", "application/json"),
            ("stix2", "application/stix+json"),
            ("pdf", "application/pdf"),
        ):
            report = self.client.get(f"/api/v1/analysis/an-001/report?format={report_format}")
            self.assertEqual(report.status_code, 200)
            self.assertIn(media_type, report.headers["content-type"])
        self.assertEqual(
            self.client.get("/api/v1/analysis/does-not-exist/report?format=json").status_code,
            404,
        )

    def test_batch_controls_reordering_and_progress_socket(self) -> None:
        files = [
            ("files", ("one.exe", io.BytesIO(pe_bytes()), "application/octet-stream")),
            ("files", ("two.dll", io.BytesIO(pe_bytes()), "application/octet-stream")),
        ]
        created = self.client.post("/api/v1/batch-upload", files=files).json()["data"]
        batch_id = created["batch_id"]
        analysis_ids = [item["id"] for item in created["analyses"]]

        pause = self.client.post(f"/api/v1/batches/{batch_id}/state/pause")
        self.assertEqual(pause.json()["data"]["state"], "paused")
        resume = self.client.post(f"/api/v1/batches/{batch_id}/state/resume")
        self.assertEqual(resume.json()["data"]["state"], "running")

        reordered = list(reversed(analysis_ids))
        order = self.client.post(
            f"/api/v1/batches/{batch_id}/order",
            json={"analysis_ids": reordered},
        )
        self.assertEqual(order.status_code, 200)
        bad_order = self.client.post(
            f"/api/v1/batches/{batch_id}/order",
            json={"analysis_ids": analysis_ids[:1]},
        )
        self.assertEqual(bad_order.status_code, 409)

        with self.client.websocket_connect(f"/api/v1/ws/analysis/{batch_id}") as socket:
            messages = []
            while sum(message["status"] == "complete" for message in messages) < 2:
                messages.append(socket.receive_json())
            self.assertEqual({message["analysis_id"] for message in messages if message["status"] == "complete"}, set(analysis_ids))
        for analysis_id in analysis_ids:
            persisted = self.client.get(f"/api/v1/analysis/{analysis_id}").json()["data"]
            self.assertEqual(persisted["status"], "complete")
            self.assertEqual(len(persisted["tool_results"]), 6)

        self.assertEqual(self.client.post("/api/v1/batches/missing/state/pause").status_code, 404)

    def test_progress_socket_accepts_the_default_ipv4_vite_origin(self) -> None:
        created = self.client.post(
            "/api/v1/batch-upload",
            files={"files": ("origin-check.exe", io.BytesIO(pe_bytes()), "application/octet-stream")},
        ).json()["data"]

        with self.client.websocket_connect(
            created["websocket_url"],
            headers={"origin": "http://127.0.0.1:5173"},
        ) as socket:
            final = None
            while final is None or final["status"] != "complete":
                final = socket.receive_json()

        self.assertEqual(final["progress"], 100)

        with self.assertRaises(WebSocketDisconnect) as rejected:
            with self.client.websocket_connect(
                created["websocket_url"],
                headers={"origin": "https://untrusted.example"},
            ):
                pass
        self.assertEqual(rejected.exception.code, 4403)

    def test_filters_sorting_and_compare_validation(self) -> None:
        filtered = self.client.get(
            "/api/v1/analyses",
            params={"q": "invoice", "file_type": "PE32", "sort": "threat_score"},
        )
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.json()["data"][0]["id"], "an-001")
        self.assertEqual(self.client.get("/api/v1/compare?ids=an-001").status_code, 422)
        self.assertEqual(
            self.client.get("/api/v1/compare?ids=an-001,missing").status_code,
            404,
        )

    def test_upload_boundaries_and_hunt_filters(self) -> None:
        bad_extension = self.client.post(
            "/api/v1/batch-upload",
            files={"files": ("sample.txt", io.BytesIO(pe_bytes()), "application/octet-stream")},
        )
        self.assertEqual(bad_extension.status_code, 422)
        oversized = self.client.post(
            "/api/v1/batch-upload",
            headers={"content-length": str(300 * 1024 * 1024)},
            files={"files": ("sample.exe", io.BytesIO(pe_bytes()), "application/octet-stream")},
        )
        self.assertEqual(oversized.status_code, 413)

        hunt = self.client.post(
            "/api/v1/hunt",
            json={
                "query": "invoice",
                "severity": "critical",
                "technique_id": "T1055",
                "limit": 10,
            },
        )
        self.assertEqual(hunt.status_code, 200)
        self.assertEqual(hunt.json()["data"][0]["id"], "an-001")

    def test_real_mode_quarantines_analyzes_and_removes_sample_without_exposing_path(self) -> None:
        normalized = {
            "tool_results": {"die": {"status": "complete", "insights": ["File type: PE64"], "result": {}}},
            "strings": [],
            "iocs": [],
            "ioc_count": 0,
            "mitre_techniques": [],
            "hashes": {"ssdeep": "3:abc:def"},
            "threat_score": 12,
            "severity": "safe",
        }
        with tempfile.TemporaryDirectory() as directory, patch.object(main_module, "ANALYSIS_MODE", "real"), patch.object(
            main_module, "SAMPLE_STORAGE_ROOT", Path(directory)
        ), patch.object(main_module, "DELETE_SAMPLES_AFTER_ANALYSIS", True), patch.object(
            main_module, "analyze_sample", new=AsyncMock(return_value=normalized)
        ) as analyze:
            created = self.client.post(
                "/api/v1/batch-upload",
                files={"files": ("fixture.exe", io.BytesIO(pe_bytes()), "application/octet-stream")},
            ).json()["data"]
            with self.client.websocket_connect(created["websocket_url"]) as socket:
                while socket.receive_json()["status"] != "complete":
                    pass
            analysis_id = created["analyses"][0]["id"]
            detail = self.client.get(f"/api/v1/analysis/{analysis_id}").json()["data"]

            self.assertEqual(detail["tool_results"]["die"]["insights"], ["File type: PE64"])
            self.assertEqual(set(detail["hashes"]), {"md5", "sha1", "sha256", "ssdeep"})
            self.assertNotIn("sample_path", detail)
            self.assertFalse(any(Path(directory).rglob("sample.bin")))
            analyzed_path = analyze.await_args.args[0]
            self.assertEqual(analyzed_path.name, "sample.bin")

    def test_tool_status_never_exposes_executable_paths(self) -> None:
        response = self.client.get("/api/v1/tools/status")

        self.assertEqual(response.status_code, 200)
        serialized = response.text.casefold()
        self.assertNotIn("c:\\", serialized)
        self.assertIn("analysis_mode", response.json()["data"])

    def test_real_mode_removes_partially_written_oversized_sample(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(main_module, "ANALYSIS_MODE", "real"), patch.object(
            main_module, "SAMPLE_STORAGE_ROOT", Path(directory)
        ), patch.object(main_module, "MAX_FILE_SIZE", 200):
            response = self.client.post(
                "/api/v1/batch-upload",
                files={"files": ("oversized.exe", io.BytesIO(pe_bytes()), "application/octet-stream")},
            )

            self.assertEqual(response.status_code, 413)
            self.assertFalse(any(Path(directory).rglob("sample.bin")))

    def test_real_mode_marks_pipeline_errors_failed_and_removes_sample(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(main_module, "ANALYSIS_MODE", "real"), patch.object(
            main_module, "SAMPLE_STORAGE_ROOT", Path(directory)
        ), patch.object(main_module, "DELETE_SAMPLES_AFTER_ANALYSIS", True), patch.object(
            main_module, "analyze_sample", new=AsyncMock(side_effect=RuntimeError("private path details"))
        ):
            created = self.client.post(
                "/api/v1/batch-upload",
                files={"files": ("fixture.exe", io.BytesIO(pe_bytes()), "application/octet-stream")},
            ).json()["data"]
            with self.client.websocket_connect(created["websocket_url"]) as socket:
                final = None
                while final is None or final["status"] not in {"complete", "failed"}:
                    final = socket.receive_json()

            detail = self.client.get(f"/api/v1/analysis/{created['analyses'][0]['id']}").json()["data"]
            self.assertEqual(final["status"], "failed")
            self.assertEqual(detail["status"], "failed")
            self.assertNotIn("private path details", str(detail))
            self.assertFalse(any(Path(directory).rglob("sample.bin")))


if __name__ == "__main__":
    unittest.main()
