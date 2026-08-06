# Static analysis tools

Sentinel Forge supports six headless static-analysis tools. The installer downloads release artifacts from their official upstream repositories into one folder.

| Tool | Official source | Purpose |
|---|---|---|
| CAPA | https://github.com/mandiant/capa/releases | Capability and MITRE ATT&CK discovery |
| FLOSS | https://github.com/mandiant/flare-floss/releases | Static, stack, tight, and decoded strings |
| Detect It Easy CLI (`diec`) | https://github.com/horsicq/DIE-engine/releases | Format, compiler, linker, and packer detection |
| YARA | https://github.com/VirusTotal/yara/releases | Rule-based matching |
| SSDeep | https://github.com/ssdeep-project/ssdeep/releases | Context-triggered fuzzy hashes |
| PEframe | https://github.com/guelfoweb/peframe | PE metadata and suspicious indicators |

Run from an elevated PowerShell on the dedicated FLARE-VM:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\Install-AnalysisTools.ps1 -InstallRoot C:\Tools\SentinelForge
. C:\Tools\SentinelForge\sentinel-tools.ps1
```

The generated environment file contains local executable paths and must not be committed. The installer does not execute malware samples. PEframe is installed from source into a dedicated virtual environment because it has no current PyPI distribution or standalone Windows release; if its legacy dependencies fail on the installed Python version, leave `PEFRAME_PATH` unset and use the remaining tools.
