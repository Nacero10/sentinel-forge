# Sentinel Forge

Sentinel Forge is a cyberdefense-style malware triage console for SOC analysts. It combines a React dashboard with a versioned FastAPI API for PE upload validation, batch progress, IOC review, MITRE ATT&CK visualization, sample comparison, hunting, and report export.

> [!IMPORTANT]
> This repository supports a safe simulator and an opt-in static CLI mode. Static mode reads uploaded PE files with configured command-line tools; it never launches the uploaded executable. It is still not a dynamic malware sandbox and should run only inside a dedicated analysis VM.

## Features

- Dashboard metrics, threat trends, recent analyses, and activity feed
- Multi-file PE upload with extension, size, signature, MD5, SHA-1, and SHA-256 checks
- WebSocket progress for CAPA, FLOSS, Detect It Easy, YARA, PEframe, and SSDeep stages
- Sample details with hashes, IOCs, ATT&CK techniques, strings, imports, exports, and sections
- Comparison of two or three analyses and shared IOC discovery
- IOC and technique hunting across stored demonstration results
- JSON, PDF, and STIX 2.1 report export
- Analyst and manager demonstration views
- Responsive dark SOC interface

## Screenshots

### SOC dashboard

![Sentinel Forge analysis operations dashboard](docs/screenshots/dashboard.png)

### Analysis overview

![AetherDesk static-analysis overview with hashes and threat score](docs/screenshots/analysis-overview.png)

### Correlated evidence

![MITRE ATT&CK mappings and normalized PE evidence](docs/screenshots/correlated-evidence.png)

## Stack

| Layer | Technology |
|---|---|
| Frontend | React 19, TypeScript, Vite, Tailwind CSS 4 |
| UI and data | Radix/shadcn-style components, React Query, Zustand, Recharts |
| Backend | FastAPI, Pydantic, Python 3.12 |
| Real-time | WebSocket |
| Reports | ReportLab, STIX 2.1 JSON |
| Deployment | Docker Compose and Nginx; Redis is optional |

## Quick start with Docker

Requirements: Docker Desktop with Docker Compose.

```powershell
docker compose up --build
```

Open [http://localhost:8080](http://localhost:8080). Redis is reserved for a future distributed worker and can be included with:

```powershell
docker compose --profile queue up --build
```

Stop the stack with `docker compose down`.

## Run locally on Windows or FLARE-VM

Requirements: Python 3.12+, Node.js 22.12+, and npm. Run the backend and frontend in separate PowerShell windows.

### Backend

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt -r backend\requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend links:

- Health: [http://localhost:8000/health](http://localhost:8000/health)
- Swagger: [http://localhost:8000/api/docs](http://localhost:8000/api/docs)

### Frontend

```powershell
cd frontend
npm install --global pnpm@10.15.1
pnpm install --frozen-lockfile
pnpm dev
```

Open [http://localhost:5173](http://localhost:5173). Vite proxies HTTP and WebSocket `/api` traffic to port 8000.

`uv` is optional; the commands above use standard Python tooling so a new FLARE-VM does not need it.

### Enable installed FLARE-VM tools

Set the tool paths and mode in the same PowerShell window that starts Uvicorn. Environment variables set in a different window are not inherited.

```powershell
Set-Location C:\path\to\sentinel-forge
. .\.venv\Scripts\Activate.ps1

$env:ANALYSIS_MODE = "real"
$env:SAMPLE_STORAGE_ROOT = "C:\SentinelData\quarantine"
$env:DELETE_SAMPLES_AFTER_ANALYSIS = "true"
# Tools installed by scripts\Install-AnalysisTools.ps1 under LOCALAPPDATA are
# discovered automatically. Explicit CAPA_PATH/FLOSS_PATH/etc. values override it.

python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Open another PowerShell and verify the backend before starting the frontend:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/api/v1/tools/status | ConvertTo-Json -Depth 6
```

The health result must say `"analysis_mode": "real"`. Tool status intentionally reports availability and configuration errors but never returns local executable paths. The reviewed `rules/sentinel-static.yar` rules are used automatically; `YARA_RULES_PATH` can override them. PEframe is optional because the built-in headless PE parser already provides headers, imports, exports, sections, entropy, mitigations, overlays, and imphash.

## Verification

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -q
```

From `frontend/`:

```powershell
pnpm test
pnpm lint
pnpm build
```

## Configuration

Copy the safe example and edit only your local file:

```powershell
Copy-Item .env.example .env
```

The application reads backend configuration from environment variables. Docker Compose supplies development defaults directly. Never commit `.env`, API tokens, malware samples, or analysis output.

To enable the demonstration token flow:

```powershell
$env:AUTH_REQUIRED = "true"
$env:SENTINEL_API_TOKEN = "replace-with-a-long-random-token"
$env:SENTINEL_SERVICE_ROLE = "analyst"
$env:SENTINEL_SERVICE_NAME = "SOC Analyst"
```

VirusTotal integration is not implemented in this web demo. A future isolated worker should read `VT_API_KEY` server-side. Never put this key in React code, screenshots, issues, commits, or chat messages, and review VirusTotal privacy rules before submitting any sample or hash.

FLARE-VM tools are discovered, in order, from explicit environment variables, `PATH`, or `%LOCALAPPDATA%\SentinelForge\tools`. Supported overrides are `CAPA_PATH`, `FLOSS_PATH`, `DIEC_PATH`, `YARA_PATH`, `SSDEEP_PATH`, and `PEFRAME_PATH`. Paths remain local and must never be hardcoded in the public repository. PowerShell paths containing spaces are supported.

To install the supported headless tools under one folder, follow [docs/TOOLS.md](docs/TOOLS.md) or run `scripts\Install-AnalysisTools.ps1` from an elevated PowerShell on the dedicated FLARE-VM.

For a command-by-command trace of an AetherDesk upload, tool invocation, parser output, and React rendering, use [docs/DEBUG_REAL_ANALYSIS.md](docs/DEBUG_REAL_ANALYSIS.md).

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/batch-upload` | Validate and enqueue multiple PE files |
| `GET` | `/api/v1/analyses` | List analyses with pagination and filters |
| `GET` | `/api/v1/analysis/{id}` | Retrieve full analysis data |
| `GET` | `/api/v1/analysis/{id}/report` | Export `pdf`, `json`, or `stix2` |
| `WS` | `/api/v1/ws/analysis/{batch_id}` | Stream batch progress |
| `POST` | `/api/v1/hunt` | Search IOCs and ATT&CK techniques |
| `GET` | `/api/v1/dashboard/stats` | Retrieve aggregate dashboard metrics |
| `GET` | `/api/v1/compare?ids=...` | Compare two or three analyses |
| `GET` | `/api/v1/tools/status` | Show safe runtime/tool readiness data |

The health response includes `analysis_mode` so deployment checks can distinguish the simulator from a connected static-analysis worker.

## Repository layout

```text
.
|-- .github/             CI and dependency update configuration
|-- backend/             FastAPI application and API tests
|-- frontend/            React/TypeScript application and tests
|-- docs/testing/        Verification notes
|-- .env.example         Safe configuration template
|-- CONTRIBUTING.md      Contribution and sample-safety rules
|-- SECURITY.md          Vulnerability reporting policy
|-- docker-compose.yml   Local container stack
`-- README.md
```

## Production boundary

A real deployment must place malware processing on isolated, disposable Windows workers—not in the public API container:

```text
Browser -> Frontend/API -> authenticated queue -> isolated Windows worker
                                      |              CAPA/FLOSS/DIE/YARA/PEframe/SSDeep
                                      +----------> normalized results and progress
```

Add persistent storage, encrypted sample handling, retention controls, audit logs, enterprise authentication, rate limiting, worker heartbeats, and VM snapshot/revert automation before production use. Do not run untrusted files on the developer workstation, API host, container host, or a FLARE-VM that contains sensitive credentials.

## Screenshots

Before publishing, add sanitized screenshots under `docs/screenshots/` and embed them here. Ensure screenshots contain no customer names, private IOCs, API keys, usernames, or local paths.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

No open-source license has been selected. Add the license you want before public release; choosing one changes the legal permissions granted to users of the repository.

## Responsible use

Use Sentinel Forge only for authorized malware research, incident response, digital forensics, and defensive security. Follow applicable law, organizational policy, data-handling requirements, and the licenses of third-party analysis tools.
