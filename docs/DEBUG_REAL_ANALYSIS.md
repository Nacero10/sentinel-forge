# Debugging real static analysis on FLARE-VM

This guide follows one upload from the browser to the CLI processes and back to the analysis detail page. It never executes the uploaded PE file.

## 1. Start the backend in real mode

Use one PowerShell window. Dot-sourcing the generated tool file changes only the current process environment, so Uvicorn must be launched from that same window.

```powershell
Set-Location C:\path\to\sentinel-forge
. .\.venv\Scripts\Activate.ps1

$env:ANALYSIS_MODE = "real"
$env:SAMPLE_STORAGE_ROOT = "C:\SentinelData\quarantine"
$env:DELETE_SAMPLES_AFTER_ANALYSIS = "true"

python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --log-level debug
```

Do not use `--reload` while diagnosing a real sample. The reloader creates a parent and child process, which makes environment and log tracing more confusing.

## 2. Verify configuration before uploading

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/api/v1/tools/status | ConvertTo-Json -Depth 6
```

Expected properties:

- `analysis_mode` is `real`.
- CAPA, FLOSS, DIE, SSDeep, and any other installed tools show `available: true`.
- YARA shows `available: true` when the executable or Python binding is available; bundled reviewed rules are selected automatically.
- PEframe may safely show unavailable; it is an optional legacy dependency.

If the mode is still `simulated`, stop Uvicorn, set the variables in that terminal, and start it again. Environment variables are read when `backend.app.main` is imported, not after the server is already running.

## 3. Test each CLI manually—static reads only

Use PowerShell's call operator (`&`) for paths containing spaces:

```powershell
$sample = "C:\path\to\AetherDesk-v74-77.exe"

& $env:CAPA_PATH -j -- $sample
& $env:FLOSS_PATH --json -- $sample
& $env:DIEC_PATH -j $sample
& $env:YARA_PATH .\rules\sentinel-static.yar $sample
& $env:SSDEEP_PATH $sample
& $env:PEFRAME_PATH -j $sample  # optional; run only when configured
```

These commands parse the file. They do not launch `AetherDesk-v74-77.exe`. A non-zero exit code, text mixed into JSON output, or a timeout explains why the corresponding tool card will be failed or incomplete. Check `$LASTEXITCODE` immediately after each command.

## 4. Upload without the frontend

This isolates backend behavior from React and the Vite proxy:

```powershell
$sample = "C:\path\to\AetherDesk-v74-77.exe"
$response = Invoke-RestMethod `
  -Uri http://127.0.0.1:8000/api/v1/batch-upload `
  -Method Post `
  -Form @{ files = Get-Item -LiteralPath $sample }

$response | ConvertTo-Json -Depth 8
$analysisId = $response.data.analyses[0].id
```

PowerShell 7 supports `-Form`. On Windows PowerShell 5.1, upload through the browser or use:

```powershell
curl.exe -F "files=@$sample" http://127.0.0.1:8000/api/v1/batch-upload
```

After progress reaches 100%, inspect the normalized result:

```powershell
$detail = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/analysis/$analysisId"
$detail.data.tool_results | ConvertTo-Json -Depth 20
$detail.data.mitre_techniques | Format-Table
$detail.data.iocs | Format-Table
$detail.data.hashes | ConvertTo-Json
```

## 5. What each tool contributes

| Tool | Raw evidence | Normalized frontend insight | Important limitation |
|---|---|---|---|
| CAPA | Capability rules, match addresses, ATT&CK, and MBC metadata | Capability cards, evidence locations, and ATT&CK techniques | A rule match is evidence, not proof of malicious intent |
| FLOSS | Static, stack, tight, and decoded strings with offsets | Searchable strings, provenance, and extracted IOCs | Strings can be unused, benign, or deliberately planted |
| DIE | File type, compiler, linker, packer detections | Human-readable format/compiler/packer observations | Packer detection does not by itself mean malware |
| YARA | Rule, namespace, tags, metadata, and bounded string-match evidence | Structured match cards and match count | Quality depends entirely on the selected rule set |
| SSDeep | Context-triggered fuzzy hash | `hashes.ssdeep` | The hash is not a verdict; it becomes useful when compared with a corpus |
| Built-in PE parser | Headers, imports, exports, sections, entropy, mitigations, overlays, and imphash | PE structure and suspicious import/section tables | Static structure cannot prove runtime behavior |
| PEframe | Extra legacy metadata | Optional tool card | Optional and may not install on modern Python versions |

The threat score is currently a transparent heuristic based on ATT&CK matches, YARA matches, and extracted URL IOCs. It is a triage aid, not a malware verdict.

## 6. How data reaches React

```text
browser FormData
  -> POST /api/v1/batch-upload
  -> validate MZ and PE signatures, calculate MD5/SHA-1/SHA-256
  -> save as quarantine/<batch>/<analysis>/sample.bin
  -> run available CLIs concurrently without a shell
  -> parse JSON/text in analysis_pipeline.py
  -> store normalized tool_results, strings, IOCs, ATT&CK, hashes
  -> GET /api/v1/analysis/{id}
  -> React Query fetch
  -> Analysis detail / Tool results
  -> delete quarantined sample when configured
```

Local filesystem paths are maintained separately from API data and are redacted from tool stdout/stderr. The frontend never receives the quarantine path.

## 7. Why a result may be missing in the UI

1. The backend was started with `ANALYSIS_MODE=simulated`.
2. Tool variables were set in a different PowerShell window.
3. A custom `YARA_RULES_PATH` points to a missing file or directory; unset it to use the bundled rules.
4. The tool timed out; increase only that tool's variable, such as `CAPA_TIMEOUT_SECONDS=300`.
5. The CLI returned non-JSON output where JSON was expected. The tool card retains `stderr`, exit code, status, and sanitized raw result for diagnosis.
6. The detail page was opened before analysis completed. Wait for the final WebSocket event, then open or refresh `/analysis/{id}`.
7. Vite cannot reach FastAPI. Confirm `http://127.0.0.1:8000/health`; the proxy is already configured to use IPv4 at port 8000.

Never paste a real malware binary, private IOC set, API key, or unredacted customer report into a public GitHub issue.
