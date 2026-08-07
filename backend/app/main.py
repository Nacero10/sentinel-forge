from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import logging
import json
import math
import os
import re
import secrets
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Body, FastAPI, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas

from .models import HuntRequest, QueueOrderRequest, SessionRequest
from .analysis_pipeline import analyze_sample
from .store import store
from .tool_runner import ToolRegistry, ToolRunner


LOGGER = logging.getLogger("sentinel_forge.analysis")
MAX_FILE_SIZE = int(os.getenv("MAX_FILE_SIZE", str(50 * 1024 * 1024)))
MAX_BATCH_SIZE = int(os.getenv("MAX_BATCH_SIZE", str(200 * 1024 * 1024)))
MAX_REQUEST_SIZE = MAX_BATCH_SIZE + 5 * 1024 * 1024
MAX_BATCH_FILES = 20
ALLOWED_ORIGINS = {
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
}
AUTH_REQUIRED = os.getenv("AUTH_REQUIRED", "false").casefold() == "true"
API_TOKEN = os.getenv("SENTINEL_API_TOKEN", "")
SERVER_ROLE = os.getenv("SENTINEL_SERVICE_ROLE", "analyst")
SERVER_NAME = os.getenv("SENTINEL_SERVICE_NAME", "Authenticated analyst")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").casefold() == "true"
ANALYSIS_MODE = os.getenv("ANALYSIS_MODE", "simulated").casefold()
if ANALYSIS_MODE not in {"simulated", "real"}:
    raise RuntimeError("ANALYSIS_MODE must be 'simulated' or 'real'")
SAMPLE_STORAGE_ROOT = Path(os.getenv("SAMPLE_STORAGE_ROOT", "quarantine")).resolve()
DELETE_SAMPLES_AFTER_ANALYSIS = os.getenv("DELETE_SAMPLES_AFTER_ANALYSIS", "true").casefold() == "true"
TOOL_REGISTRY = ToolRegistry.from_environment()
TOOL_RUNNER = ToolRunner(TOOL_REGISTRY)
SESSIONS: dict[str, dict[str, str]] = {}
TOOLS = [
    ("capa", "Mapping capabilities with CAPA"),
    ("floss", "Extracting strings with FLOSS"),
    ("die", "Identifying packer with Detect It Easy"),
    ("yara", "Matching defensive YARA rules"),
    ("peframe", "Inspecting PE metadata with PEframe"),
    ("ssdeep", "Calculating fuzzy similarity"),
]

app = FastAPI(
    title="Sentinel Forge Threat Analysis API",
    version="1.0.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(ALLOWED_ORIGINS),
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-User-Role", "X-Analyst-Name"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    if request.url.path == "/api/v1/batch-upload":
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > MAX_REQUEST_SIZE:
            return JSONResponse(
                status_code=413,
                content={"error": {"code": "request_too_large", "message": "Upload request exceeds the batch limit"}},
            )
    if AUTH_REQUIRED and request.url.path.startswith("/api/v1/") and request.url.path != "/api/v1/session":
        authorization = request.headers.get("authorization", "")
        presented = authorization.removeprefix("Bearer ").strip()
        session = request.cookies.get("sentinel_session", "")
        has_session = session in SESSIONS
        has_bearer = bool(API_TOKEN and hmac.compare_digest(presented, API_TOKEN))
        if not has_session and not has_bearer:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "unauthorized", "message": "Authentication required"}},
                headers={"WWW-Authenticate": "Bearer"},
            )
    response = await call_next(request)
    if request.url.path.startswith("/api/v1/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/docs"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'; "
            "script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com"
        )
    else:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


@app.post("/api/v1/session")
async def create_session(payload: SessionRequest, response: Response) -> dict[str, Any]:
    if not AUTH_REQUIRED:
        return envelope({"authenticated": True, "role": "analyst", "mode": "development"})
    if not API_TOKEN or not hmac.compare_digest(payload.access_token, API_TOKEN):
        raise api_error(401, "invalid_credentials", "The access token is invalid")
    session_id = secrets.token_urlsafe(32)
    SESSIONS[session_id] = {"role": SERVER_ROLE, "name": SERVER_NAME}
    response.set_cookie(
        "sentinel_session",
        session_id,
        max_age=8 * 60 * 60,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return envelope({"authenticated": True, "role": SERVER_ROLE, "name": SERVER_NAME})


def envelope(data: Any, *, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = {"data": data}
    if meta is not None:
        payload["meta"] = meta
    return payload


def api_error(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": {"code": code, "message": message}})


@app.exception_handler(HTTPException)
async def http_error_handler(_, exc: HTTPException):
    if isinstance(exc.detail, dict) and "error" in exc.detail:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": "request_error", "message": str(exc.detail)}},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_, exc: RequestValidationError):
    details = [
        {
            "field": ".".join(str(part) for part in error["loc"] if part not in {"body", "query", "path"}),
            "message": error["msg"],
            "code": error["type"],
        }
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "validation_error",
                "message": "Request validation failed",
                "details": details,
            }
        },
    )


def summary(item: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "id",
        "filename",
        "file_type",
        "size",
        "threat_score",
        "severity",
        "status",
        "submitted_at",
        "completed_at",
        "analysis_time",
        "ioc_count",
        "uploader",
    )
    return {field: item.get(field) for field in fields}


@app.get("/health")
async def health() -> dict[str, Any]:
    available = sum(bool(item["available"]) for item in TOOL_REGISTRY.public_status().values())
    return {"status": "healthy", "analysis_mode": ANALYSIS_MODE, "available_tools": available}


@app.get("/api/v1/tools/status")
async def tools_status() -> dict[str, Any]:
    return envelope({"analysis_mode": ANALYSIS_MODE, "tools": TOOL_REGISTRY.public_status()})


@app.get("/api/v1/dashboard/stats")
async def dashboard_stats(x_user_role: Annotated[str, Header()] = "analyst") -> dict[str, Any]:
    analyses = store.list()
    completed = [item for item in analyses if item["status"] == "complete"]
    threats = [item for item in completed if item["severity"] in {"malicious", "critical"}]
    all_iocs = {ioc["value"] for item in completed for ioc in item.get("iocs", [])}
    avg_time = sum(item.get("analysis_time") or 0 for item in completed) / max(1, len(completed))
    trend = [
        {"date": "Jul 21", "safe": 4, "suspicious": 3, "malicious": 2, "critical": 1},
        {"date": "Jul 22", "safe": 6, "suspicious": 4, "malicious": 3, "critical": 1},
        {"date": "Jul 23", "safe": 5, "suspicious": 6, "malicious": 2, "critical": 2},
        {"date": "Jul 24", "safe": 7, "suspicious": 4, "malicious": 5, "critical": 1},
        {"date": "Jul 25", "safe": 8, "suspicious": 5, "malicious": 4, "critical": 2},
        {"date": "Jul 26", "safe": 6, "suspicious": 7, "malicious": 3, "critical": 3},
        {"date": "Jul 27", "safe": 9, "suspicious": 5, "malicious": 6, "critical": 2},
    ]
    activity = [
        {
            "id": f"activity-{item['id']}",
            "actor": item["uploader"],
            "action": "completed analysis of",
            "target": item["filename"],
            "status": item["status"],
            "time": item["submitted_at"],
        }
        for item in analyses[:6]
    ]
    data = {
        "total_samples": len(analyses),
        "threats_detected": len(threats),
        "avg_analysis_time": round(avg_time, 1),
        "active_iocs": len(all_iocs),
        "trend": trend,
        "activity": activity,
        "viewer_role": SERVER_ROLE if AUTH_REQUIRED else (x_user_role if x_user_role in {"analyst", "manager"} else "analyst"),
    }
    return envelope(data)


@app.get("/api/v1/analyses")
async def list_analyses(
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=100)] = 20,
    severity: Literal["safe", "suspicious", "malicious", "critical"] | None = None,
    file_type: str | None = Query(default=None, max_length=64),
    q: str | None = Query(default=None, max_length=200),
    sort: Literal["-submitted_at", "submitted_at", "-threat_score", "threat_score"] = "-submitted_at",
) -> dict[str, Any]:
    analyses = store.list()
    if severity:
        analyses = [item for item in analyses if item["severity"] == severity]
    if file_type:
        analyses = [item for item in analyses if file_type.casefold() in item["file_type"].casefold()]
    if q:
        analyses = [item for item in analyses if q.casefold() in item["filename"].casefold()]
    field = sort.removeprefix("-")
    analyses.sort(key=lambda item: item.get(field) or "", reverse=sort.startswith("-"))
    total = len(analyses)
    start = (page - 1) * per_page
    pages = max(1, math.ceil(total / per_page))
    return envelope(
        [summary(item) for item in analyses[start : start + per_page]],
        meta={"total": total, "page": page, "per_page": per_page, "total_pages": pages},
    )


@app.get("/api/v1/analysis/{analysis_id}")
async def get_analysis(analysis_id: str) -> dict[str, Any]:
    item = store.get(analysis_id)
    if not item:
        raise api_error(404, "analysis_not_found", "Analysis not found")
    return envelope(item)


async def read_valid_pe(upload: UploadFile, destination: Path | None = None) -> tuple[str, int, dict[str, str]]:
    clean_name = Path(upload.filename or "sample.exe").name
    if not re.fullmatch(r"[\w .()\-]{1,180}\.(?:exe|dll|sys|scr)", clean_name, re.IGNORECASE):
        raise api_error(422, "invalid_pe", "Only PE file extensions are accepted")
    output = None
    succeeded = False
    try:
        header = await upload.read(64)
        if len(header) < 64 or header[:2] != b"MZ":
            raise api_error(422, "invalid_pe", "File does not have a valid DOS header")
        pe_offset = int.from_bytes(header[0x3C:0x40], "little")
        if pe_offset < 64 or pe_offset > min(MAX_FILE_SIZE - 24, 16 * 1024 * 1024):
            raise api_error(422, "invalid_pe", "File contains an invalid PE header offset")
        await upload.seek(pe_offset)
        if await upload.read(4) != b"PE\0\0":
            raise api_error(422, "invalid_pe", "File does not contain a valid PE signature")
        await upload.seek(0)
        if destination is not None:
            destination.parent.mkdir(parents=True, exist_ok=True)
            output = destination.open("xb")
        digests = {
            "md5": hashlib.md5(usedforsecurity=False),
            "sha1": hashlib.sha1(usedforsecurity=False),
            "sha256": hashlib.sha256(),
        }
        size = 0
        while chunk := await upload.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_FILE_SIZE:
                raise api_error(413, "file_too_large", f"Files must not exceed {MAX_FILE_SIZE // (1024 * 1024)} MB")
            for digest in digests.values():
                digest.update(chunk)
            if output is not None:
                await asyncio.to_thread(output.write, chunk)
        succeeded = True
        return clean_name, size, {name: digest.hexdigest() for name, digest in digests.items()}
    finally:
        if output is not None:
            output.close()
        if destination is not None and not succeeded:
            destination.unlink(missing_ok=True)
        await upload.close()


def remove_quarantined_sample(path: Path) -> None:
    resolved = path.resolve()
    if not resolved.is_relative_to(SAMPLE_STORAGE_ROOT):
        raise RuntimeError("Refusing to remove a sample outside SAMPLE_STORAGE_ROOT")
    resolved.unlink(missing_ok=True)
    for directory in (resolved.parent, resolved.parent.parent):
        try:
            directory.rmdir()
        except OSError:
            break


@app.post("/api/v1/batch-upload", status_code=202)
async def batch_upload(
    files: Annotated[list[UploadFile], File(min_length=1, max_length=MAX_BATCH_FILES)],
    x_analyst_name: Annotated[str, Header(max_length=80)] = "Current analyst",
) -> dict[str, Any]:
    if len(files) > MAX_BATCH_FILES:
        raise api_error(422, "batch_too_large", f"A batch may contain at most {MAX_BATCH_FILES} files")
    batch_id = f"batch-{uuid.uuid4().hex[:12]}"
    validated: list[tuple[str, str, int, dict[str, str], Path | None]] = []
    total_size = 0
    try:
        for upload in files:
            analysis_id = f"an-{uuid.uuid4().hex[:10]}"
            sample_path = SAMPLE_STORAGE_ROOT / batch_id / analysis_id / "sample.bin" if ANALYSIS_MODE == "real" else None
            clean_name, size, hashes = await read_valid_pe(upload, sample_path)
            total_size += size
            if total_size > MAX_BATCH_SIZE:
                if sample_path is not None:
                    remove_quarantined_sample(sample_path)
                raise api_error(413, "batch_too_large", f"Combined batch size must not exceed {MAX_BATCH_SIZE // (1024 * 1024)} MB")
            validated.append((analysis_id, clean_name, size, hashes, sample_path))
    except Exception:
        for _, _, _, _, path in validated:
            if path is not None:
                remove_quarantined_sample(path)
        raise
    created: list[dict[str, Any]] = []
    for analysis_id, clean_name, size, hashes, sample_path in validated:
        item = {
            "id": analysis_id,
            "filename": clean_name,
            "file_type": "Portable Executable",
            "size": size,
            "entropy": None,
            "threat_score": 0,
            "severity": "safe",
            "status": "queued",
            "submitted_at": datetime.now(UTC).isoformat(),
            "completed_at": None,
            "analysis_time": None,
            "ioc_count": 0,
            "uploader": SERVER_NAME if AUTH_REQUIRED else x_analyst_name,
            "hashes": hashes,
            "iocs": [],
            "mitre_techniques": [],
            "tool_results": {},
            "strings": [],
            "imports": [],
            "exports": [],
            "sections": [],
        }
        store.add(item)
        if sample_path is not None:
            store.set_sample_path(analysis_id, sample_path)
        created.append(summary(item))
    store.create_batch(batch_id, [item["id"] for item in created])
    task = asyncio.create_task(process_batch(batch_id), name=f"analysis-{batch_id}")
    app.state.analysis_tasks = getattr(app.state, "analysis_tasks", set())
    app.state.analysis_tasks.add(task)
    task.add_done_callback(app.state.analysis_tasks.discard)
    return envelope({"batch_id": batch_id, "analyses": created, "websocket_url": f"/api/v1/ws/analysis/{batch_id}"})


async def process_batch(batch_id: str) -> None:
    total = len(store.batch(batch_id) or [])
    completed: set[str] = set()
    while len(completed) < total:
        analysis_ids = store.batch(batch_id) or []
        analysis_id = next((candidate for candidate in analysis_ids if candidate not in completed), None)
        if analysis_id is None:
            break
        file_index = len(completed) + 1
        started = time.monotonic()
        store.update(analysis_id, status="analyzing")
        while store.batch_state(batch_id) == "paused":
            await asyncio.sleep(0.1)
        if ANALYSIS_MODE == "real":
            sample_path = store.sample_path(analysis_id)
            completed_tools = 0

            async def emit(tool: str, state: str) -> None:
                nonlocal completed_tools
                if state != "running":
                    completed_tools += 1
                message = next((label for name, label in TOOLS if name == tool), tool)
                store.add_progress(
                    batch_id,
                    {
                        "batch_id": batch_id,
                        "analysis_id": analysis_id,
                        "file_index": file_index,
                        "total_files": total,
                        "progress": min(94, round(max(1, completed_tools) / len(TOOLS) * 94)),
                        "tool": tool,
                        "status": "running" if state == "running" else ("failed" if state == "failed" else "running"),
                        "message": f"{message}: {state}",
                    },
                )

            if sample_path is None or not sample_path.is_file():
                normalized = {"tool_results": {}, "strings": [], "iocs": [], "ioc_count": 0, "mitre_techniques": [], "hashes": {}, "threat_score": 0, "severity": "safe"}
                final_status = "failed"
            else:
                try:
                    normalized = await analyze_sample(sample_path, TOOL_REGISTRY, TOOL_RUNNER, emit)
                    final_status = "complete"
                except Exception:
                    LOGGER.exception("Static analysis pipeline failed for analysis_id=%s", analysis_id)
                    normalized = {
                        "tool_results": {
                            "pipeline": {
                                "status": "failed",
                                "insights": ["The internal analysis pipeline failed; inspect the backend log"],
                            }
                        },
                        "strings": [],
                        "iocs": [],
                        "ioc_count": 0,
                        "mitre_techniques": [],
                        "hashes": {},
                        "threat_score": 0,
                        "severity": "safe",
                    }
                    final_status = "failed"
            current = store.get(analysis_id) or {}
            merged_hashes = dict(current.get("hashes", {})) | normalized.pop("hashes", {})
            store.update(
                analysis_id,
                **normalized,
                hashes=merged_hashes,
                status=final_status,
                completed_at=datetime.now(UTC).isoformat(),
                analysis_time=round(time.monotonic() - started, 2),
            )
            if sample_path is not None and DELETE_SAMPLES_AFTER_ANALYSIS:
                remove_quarantined_sample(sample_path)
                store.clear_sample_path(analysis_id)
            completion_message = "Analysis complete" if final_status == "complete" else "Analysis failed: sample unavailable"
            completion_status = "complete" if final_status == "complete" else "failed"
        else:
            for tool_index, (tool, message) in enumerate(TOOLS, start=1):
                while store.batch_state(batch_id) == "paused":
                    await asyncio.sleep(0.1)
                event = {
                    "batch_id": batch_id,
                    "analysis_id": analysis_id,
                    "file_index": file_index,
                    "total_files": total,
                    "progress": round(tool_index / len(TOOLS) * 94),
                    "tool": tool,
                    "status": "running",
                    "message": message,
                }
                store.add_progress(batch_id, event)
                await asyncio.sleep(0.12)
            store.update(
                analysis_id,
                status="complete",
                completed_at=datetime.now(UTC).isoformat(),
                analysis_time=round(len(TOOLS) * 0.12, 2),
                tool_results={tool: {"status": "complete", "duration": round(0.12 + index * 0.03, 2)} for index, (tool, _) in enumerate(TOOLS)},
            )
            completion_message = "Analysis complete"
            completion_status = "complete"
        store.add_progress(
            batch_id,
            {
                "batch_id": batch_id,
                "analysis_id": analysis_id,
                "file_index": file_index,
                "total_files": total,
                "progress": 100,
                "tool": None,
                "status": completion_status,
                "message": completion_message,
            },
        )
        completed.add(analysis_id)
    store.set_batch_state(batch_id, "complete")


@app.post("/api/v1/batches/{batch_id}/state/{action}")
async def control_batch(batch_id: str, action: Literal["pause", "resume"]) -> dict[str, Any]:
    state = "paused" if action == "pause" else "running"
    if not store.set_batch_state(batch_id, state):
        raise api_error(404, "batch_not_found", "Batch not found")
    return envelope({"batch_id": batch_id, "state": state})


@app.post("/api/v1/batches/{batch_id}/order")
async def reorder_batch(batch_id: str, payload: QueueOrderRequest) -> dict[str, Any]:
    if not store.reorder(batch_id, payload.analysis_ids):
        raise api_error(409, "invalid_queue_order", "Queue order must contain every analysis in this batch exactly once")
    return envelope({"batch_id": batch_id, "analysis_ids": payload.analysis_ids})


@app.websocket("/api/v1/ws/analysis/{batch_id}")
async def analysis_progress(websocket: WebSocket, batch_id: str) -> None:
    origin = websocket.headers.get("origin")
    if origin and origin not in ALLOWED_ORIGINS:
        await websocket.close(code=4403, reason="Origin not allowed")
        return
    if AUTH_REQUIRED:
        presented = websocket.cookies.get("sentinel_session", "")
        if presented not in SESSIONS:
            await websocket.close(code=4401, reason="Authentication required")
            return
    analysis_ids = store.batch(batch_id)
    if analysis_ids is None:
        await websocket.close(code=4404, reason="Batch not found")
        return
    await websocket.accept()
    try:
        cursor = 0
        while True:
            events = store.progress_since(batch_id, cursor)
            for event in events:
                await websocket.send_json(event)
                cursor += 1
            if store.batch_state(batch_id) == "complete" and not events:
                break
            await asyncio.sleep(0.05)
        await websocket.close(code=1000)
    except WebSocketDisconnect:
        return


def _ioc_values(item: dict[str, Any]) -> set[str]:
    return {ioc["value"] for ioc in item.get("iocs", [])}


def _stix_pattern(ioc: dict[str, str]) -> str:
    value = ioc["value"].replace("\\", "\\\\").replace("'", "\\'")
    object_path = {
        "ip": "ipv4-addr:value",
        "domain": "domain-name:value",
        "url": "url:value",
        "registry": "windows-registry-key:key",
        "mutex": "file:name",
    }.get(ioc["type"], "file:name")
    return f"[{object_path} = '{value}']"


def _render_pdf(item: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    pdf = Canvas(buffer, pagesize=A4)
    pdf.setTitle(f"Threat report - {item['filename']}")
    pdf.drawString(72, 800, "SENTINEL FORGE // STATIC ANALYSIS REPORT")
    pdf.drawString(72, 770, f"Sample: {item['filename'][:90]}")
    pdf.drawString(72, 750, f"Threat score: {item['threat_score']}/100 ({item['severity'].upper()})")
    pdf.drawString(72, 730, f"SHA-256: {item.get('hashes', {}).get('sha256', 'Unavailable')}")
    pdf.drawString(72, 700, "Indicators of compromise")
    y = 680
    for ioc in item.get("iocs", [])[:500]:
        if y < 72:
            pdf.showPage()
            y = 800
        value = "".join(character for character in ioc["value"] if character.isprintable())
        pdf.drawString(84, y, f"{ioc['type'].upper()}: {value[:76]}")
        y -= 18
    pdf.save()
    return buffer.getvalue()


@app.get("/api/v1/compare")
async def compare(ids: Annotated[str, Query(min_length=3, max_length=200)]) -> dict[str, Any]:
    selected_ids = list(dict.fromkeys(part.strip() for part in ids.split(",") if part.strip()))
    if not 2 <= len(selected_ids) <= 3:
        raise api_error(422, "invalid_comparison", "Select two or three unique analyses")
    analyses = [store.get(analysis_id) for analysis_id in selected_ids]
    if any(item is None for item in analyses):
        raise api_error(404, "analysis_not_found", "One or more analyses were not found")
    typed = [item for item in analyses if item is not None]
    shared = sorted(set.intersection(*(_ioc_values(item) for item in typed)))
    import_sets = [{entry["function"] for entry in item.get("imports", [])} for item in typed]
    import_similarity = round(100 * len(set.intersection(*import_sets)) / max(1, len(set.union(*import_sets))))
    technique_map = {
        item["id"]: [{"id": tech["id"], "name": tech["name"]} for tech in item.get("mitre_techniques", [])]
        for item in typed
    }
    return envelope(
        {
            "samples": [summary(item) | {"hashes": item.get("hashes", {})} for item in typed],
            "shared_iocs": shared,
            "similarity_score": min(99, import_similarity + (24 if shared else 0)),
            "technique_diff": technique_map,
        }
    )


def _hunt_match(item: dict[str, Any], payload: HuntRequest) -> tuple[bool, list[dict[str, str]]]:
    if payload.severity and item["severity"] != payload.severity:
        return False, []
    if payload.technique_id and not any(t["id"] == payload.technique_id for t in item.get("mitre_techniques", [])):
        return False, []
    query = payload.query.strip()
    match = re.fullmatch(r'(?:ioc|domain|ip|url):"([^"]+)"', query, re.IGNORECASE)
    needle = (match.group(1) if match else query).casefold()
    matches = [ioc for ioc in item.get("iocs", []) if needle in ioc["value"].casefold()]
    if payload.technique_id and not needle:
        return True, matches
    return bool(matches or needle in item["filename"].casefold()), matches


@app.post("/api/v1/hunt")
async def hunt(payload: HuntRequest = Body()) -> dict[str, Any]:
    results = []
    for item in store.list():
        matched, iocs = _hunt_match(item, payload)
        if matched:
            results.append(summary(item) | {"matched_iocs": iocs, "techniques": item.get("mitre_techniques", [])})
    return envelope(results[: payload.limit], meta={"total": len(results), "query": payload.query})


@app.get("/api/v1/analysis/{analysis_id}/report")
async def download_report(
    analysis_id: str,
    format: Literal["pdf", "json", "stix2"] = Query(),
) -> Response:
    item = store.get(analysis_id)
    if not item:
        raise api_error(404, "analysis_not_found", "Analysis not found")
    safe_stem = re.sub(r"[^A-Za-z0-9_.-]", "_", item["filename"])
    if format == "json":
        content = await asyncio.to_thread(json.dumps, item, indent=2)
        return Response(
            content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{safe_stem}.json"'},
        )
    if format == "stix2":
        objects = [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, ioc['value'])}",
                "created": item["submitted_at"],
                "modified": item["submitted_at"],
                "name": f"{ioc['type']} observed in {item['filename']}",
                "pattern_type": "stix",
                "pattern": _stix_pattern(ioc),
                "valid_from": item["submitted_at"],
            }
            for ioc in item.get("iocs", [])
        ]
        bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
        content = await asyncio.to_thread(json.dumps, bundle, indent=2)
        return Response(
            content,
            media_type="application/stix+json",
            headers={"Content-Disposition": f'attachment; filename="{safe_stem}.stix2.json"'},
        )
    content = await asyncio.to_thread(_render_pdf, item)
    return StreamingResponse(
        io.BytesIO(content),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_stem}.pdf"'},
    )
