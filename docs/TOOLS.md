# Static analysis tools

Sentinel Forge supports five primary headless static-analysis CLIs plus an optional legacy PEframe adapter. The installer downloads release artifacts from their official upstream repositories into one folder.

| Tool | Official source | Purpose |
|---|---|---|
| CAPA | https://github.com/mandiant/capa/releases | Capability and MITRE ATT&CK discovery |
| FLOSS | https://github.com/mandiant/flare-floss/releases | Static, stack, tight, and decoded strings |
| Detect It Easy CLI (`diec`) | https://github.com/horsicq/DIE-engine/releases | Format, compiler, linker, and packer detection |
| YARA | https://github.com/VirusTotal/yara/releases | Rule-based matching |
| SSDeep | https://github.com/ssdeep-project/ssdeep/releases | Context-triggered fuzzy hashes |
| Built-in `pefile` parser | https://github.com/erocarrera/pefile | PE headers, entropy, mitigations, imports, exports, sections, overlay, and imphash |
| PEframe (optional) | https://github.com/guelfoweb/peframe | Additional legacy PE metadata |

Run from an elevated PowerShell on the dedicated FLARE-VM:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\Install-AnalysisTools.ps1
. "$env:LOCALAPPDATA\SentinelForge\tools\sentinel-tools.ps1"
```

The application automatically discovers this default install folder, so dot-sourcing the generated file is optional. The environment file is useful when you choose a custom `-InstallRoot`. It contains local executable paths and must not be committed. The installer does not execute malware samples. PEframe is skipped by default because its current source package does not create a working Windows console entry point on modern Python; the built-in parser replaces its essential evidence. To experiment with it, pass `-IncludeLegacyPEframe` and leave `PEFRAME_PATH` unset if installation fails.

YARA is an engine, not a signature feed. Sentinel Forge ships a small reviewed triage rule file at `rules/sentinel-static.yar` and selects it automatically. Set `YARA_RULES_PATH` only to override it with your own reviewed `.yar`/`.yara` file. The installer deliberately does not download an unversioned third-party rule collection because rule provenance, licensing, false-positive testing, and update policy belong to the operator.

```powershell
$env:YARA_RULES_PATH = 'C:\Tools\SentinelForge\rules\soc-reviewed.yar'
```

Use [DEBUG_REAL_ANALYSIS.md](DEBUG_REAL_ANALYSIS.md) to verify availability and trace an upload through every parser.
