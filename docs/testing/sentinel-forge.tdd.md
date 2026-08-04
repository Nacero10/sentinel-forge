# Sentinel Forge TDD Evidence

## Source

User journeys were derived directly from the requested SOC workflow. No external plan file was used.

## User journeys

1. As an analyst, I can stage valid PE files and reject invalid files before analysis.
2. As an analyst, I can monitor every file and engine in a batch through real-time progress.
3. As an analyst, I can open normalized analysis details, IOCs, MITRE techniques, and reports.
4. As a threat hunter, I can pivot from an IOC or technique to every matching sample.
5. As an analyst, I can compare two or three samples and see shared evidence.
6. As a manager, I can view aggregate volume, threat, IOC, and runtime metrics.

## RED and GREEN evidence

| Behavior | RED evidence | GREEN evidence |
|---|---|---|
| Frontend PE validation, threat classification, IOC overlap, progress normalization | Vitest failed to resolve missing `src/lib/domain.ts` | `4 passed` in `tests/domain.test.ts` |
| Versioned FastAPI contracts | Pytest failed with `ModuleNotFoundError: No module named 'backend.app'` | `9 passed` in `backend/tests/test_api.py` |
| Frontend production compilation | Initial `tsc` found missing Vite types and invalid config typing | `tsc -b` and Vite production build completed |

## Test specification

| # | What is guaranteed | Test target | Type | Result |
|---|---|---|---|---|
| 1 | Only byte streams beginning with the PE `MZ` signature pass client validation | `frontend/tests/domain.test.ts` | Unit | PASS |
| 2 | Threat-score thresholds produce stable semantic labels | `frontend/tests/domain.test.ts` | Unit | PASS |
| 3 | Shared IOC intersections are unique and deterministic | `frontend/tests/domain.test.ts` | Unit | PASS |
| 4 | Progress values are bounded and receive accessible file/tool labels | `frontend/tests/domain.test.ts` | Unit | PASS |
| 5 | Dashboard and paginated analysis contracts return expected envelopes | `backend/tests/test_api.py` | Integration | PASS |
| 6 | Non-PE uploads are rejected without server path disclosure | `backend/tests/test_api.py` | Security integration | PASS |
| 7 | Multiple valid PE files create one batch | `backend/tests/test_api.py` | Integration | PASS |
| 8 | Queue pause/resume, ordering, and WebSocket progress work | `backend/tests/test_api.py` | Integration | PASS |
| 9 | Hunt and comparison return pivotable normalized data | `backend/tests/test_api.py` | Integration | PASS |
| 10 | JSON, PDF, and STIX2 formats are allowlisted | `backend/tests/test_api.py` | Integration | PASS |

## Coverage and known gaps

- Backend: `90%` total coverage from the final `pytest --cov=backend.app` run.
- Frontend domain module: `85.71%` statement coverage and `86.66%` branch coverage.
- Full frontend global coverage is below 80% because route-level component and browser E2E tests are not yet included. The failed full coverage run is retained as honest evidence rather than hidden by lowering the global threshold.
- A production follow-up should add Playwright journeys for upload, WebSocket completion, report download, keyboard shortcuts, role presentation, IOC copy, and responsive navigation.
- The real Windows malware runner is absent from this workspace; WebSocket progress is simulated and upload bytes are not executed.

## Validation commands

```powershell
backend\.venv\Scripts\python -m pytest backend\tests --cov=backend.app --cov-report=term-missing -q
cd frontend
node node_modules\vitest\vitest.mjs run
node node_modules\typescript\bin\tsc -b
node node_modules\vite\bin\vite.js build
```

No Git checkpoint commits were created because this folder is untracked inside a larger, unrelated parent repository with extensive unrelated changes.
