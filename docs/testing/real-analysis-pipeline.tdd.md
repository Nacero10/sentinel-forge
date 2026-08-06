# Real static-analysis pipeline: TDD evidence

## Red contracts

The implementation began with failing tests for three boundaries:

1. installed tools must run concurrently and unavailable tools must remain visible;
2. CAPA, FLOSS, DIE, YARA, SSDeep, and PEframe output must normalize into the frontend schema;
3. uploaded bytes must live only in a private quarantine path and be deleted after analysis.

The first run failed because `backend.app.analysis_pipeline` did not exist. Later red tests caught modern CAPA `parts` metadata, missing unavailable-tool progress, local path leakage, partially written upload cleanup, pipeline-exception cleanup, and unbounded raw output.

## Green implementation

- `ToolRunner` invokes executables with `asyncio.create_subprocess_exec` and no shell.
- `analyze_sample` uses `asyncio.gather` for parallel static reads.
- The normalizer extracts strings, URL IOCs, MITRE ATT&CK metadata, YARA match names, DIE observations, and SSDeep hashes.
- API-facing tool results contain human-readable insights and at most a 12,000-character raw preview per tool. Stderr is bounded to 8,000 characters.
- Sample paths are stored separately from analysis JSON, redacted from CLI output, and removed after success or failure.
- `/api/v1/tools/status` exposes readiness without filesystem paths.

## Verification

Backend regression suite:

```text
23 passed in 2.20s
```

Frontend verification:

```text
5 tests passed
eslint passed
tsc -b passed
vite production build passed
```

An end-to-end real-mode run used `C:\Windows\System32\notepad.exe` as a harmless PE fixture. The uploaded executable was parsed but never launched.

```text
Runtime mode: real
Available tools: 4/6
CAPA: complete, 11 ATT&CK techniques
FLOSS: complete, 2,431 strings
DIE: complete, PE64 / MSVC / Visual Studio metadata
SSDeep: complete, fuzzy hash parsed
YARA: unavailable because no rule file was configured
PEframe: unavailable because the optional executable was absent
Final API payload: 68,520 bytes
Largest raw preview: 12,000 characters
Raw result field leaked: false
Quarantine sample remaining: false
```

The first scoring formula incorrectly labeled Notepad critical. A red regression test now requires generic CAPA techniques and ordinary embedded URLs to remain below the suspicious threshold when there are no YARA matches. The corrected fixture score was 28. This demonstrates why the score is documented as a triage heuristic rather than a malware verdict.
