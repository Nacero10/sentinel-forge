from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


Severity = Literal["safe", "suspicious", "malicious", "critical"]


class HuntRequest(BaseModel):
    query: str = Field(min_length=1, max_length=500)
    severity: Severity | None = None
    technique_id: str | None = Field(default=None, pattern=r"^T\d{4}(?:\.\d{3})?$")
    limit: int = Field(default=50, ge=1, le=500)


class QueueOrderRequest(BaseModel):
    analysis_ids: list[str] = Field(min_length=1, max_length=20)


class SessionRequest(BaseModel):
    access_token: str = Field(min_length=16, max_length=512)


class AnalysisSummary(BaseModel):
    id: str
    filename: str
    file_type: str
    size: int
    threat_score: int
    severity: Severity
    status: Literal["queued", "analyzing", "complete", "failed", "paused"]
    submitted_at: str
    completed_at: str | None = None
    analysis_time: float | None = None
    ioc_count: int = 0
    uploader: str


class ProgressEvent(BaseModel):
    batch_id: str
    analysis_id: str
    file_index: int
    total_files: int
    progress: int = Field(ge=0, le=100)
    tool: str | None = None
    status: Literal["queued", "running", "complete", "failed", "paused"]
    message: str
