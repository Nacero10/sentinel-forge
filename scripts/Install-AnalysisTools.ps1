[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'SentinelForge\tools'),
    [switch]$IncludeLegacyPEframe,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
if ([IO.Path]::GetPathRoot($InstallRoot) -eq $InstallRoot) {
    throw 'InstallRoot must be a dedicated folder, not a drive root.'
}
$blockedRoots = @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)}) |
    Where-Object { $_ } |
    ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') }
if ($blockedRoots | Where-Object { $InstallRoot.TrimEnd('\').StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) {
    throw 'InstallRoot must not be inside Windows or Program Files.'
}

$manifest = [Collections.Generic.List[object]]::new()

function Get-ReleaseAsset {
    param(
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$AssetPattern,
        [Parameter(Mandatory)][string]$Destination
    )

    $headers = @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'SentinelForge-Installer' }
    if ($env:GITHUB_TOKEN) { $headers.Authorization = "Bearer $($env:GITHUB_TOKEN)" }
    $releases = @(Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases?per_page=20" -Headers $headers)
    $release = $releases |
        Where-Object { -not $_.draft -and -not $_.prerelease -and @($_.assets | Where-Object { $_.name -match $AssetPattern }).Count -eq 1 } |
        Select-Object -First 1
    if (-not $release) {
        throw "No stable $Repository release contains exactly one asset matching '$AssetPattern'."
    }
    $matches = @($release.assets | Where-Object { $_.name -match $AssetPattern })

    Invoke-WebRequest -Uri $matches[0].browser_download_url -Headers $headers -OutFile $Destination
    $sha256 = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
    $digestProperty = $matches[0].PSObject.Properties['digest']
    if ($digestProperty -and $digestProperty.Value -match '^sha256:(?<hash>[a-fA-F0-9]{64})$') {
        if ($sha256 -ne $Matches.hash.ToLowerInvariant()) {
            throw "SHA-256 verification failed for $($matches[0].name)."
        }
    }
    [pscustomobject]@{
        Repository = $Repository
        Version = $release.tag_name
        Asset = $matches[0].name
        Sha256 = $sha256
        Source = $matches[0].browser_download_url
    }
}

function Install-ReleaseZip {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$AssetPattern
    )

    $destination = Join-Path $InstallRoot $Name
    if ((Test-Path -LiteralPath $destination) -and -not $Force) {
        Write-Host "SKIP $Name (already exists; use -Force to replace)" -ForegroundColor Yellow
        return
    }

    $archive = Join-Path $downloadRoot "$Name.zip"
    $staging = Join-Path $downloadRoot "$Name-extracted"
    $release = Get-ReleaseAsset -Repository $Repository -AssetPattern $AssetPattern -Destination $archive
    Expand-Archive -LiteralPath $archive -DestinationPath $staging -Force
    if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Recurse -Force }
    Move-Item -LiteralPath $staging -Destination $destination
    $manifest.Add($release)
    Write-Host "OK   $Name $($release.Version) ($($release.Asset))" -ForegroundColor Green
}

function Find-Executable {
    param([string]$Folder, [string[]]$Names)
    foreach ($name in $Names) {
        $match = Get-ChildItem -LiteralPath $Folder -Filter $name -File -Recurse -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($match) { return $match.FullName }
    }
    return $null
}

New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
$downloadRoot = Join-Path $InstallRoot '.downloads'
if (Test-Path -LiteralPath $downloadRoot) { Remove-Item -LiteralPath $downloadRoot -Recurse -Force }
New-Item -ItemType Directory -Path $downloadRoot -Force | Out-Null

try {
    Install-ReleaseZip -Name 'capa' -Repository 'mandiant/capa' -AssetPattern '(?i)windows.*\.zip$'
    Install-ReleaseZip -Name 'floss' -Repository 'mandiant/flare-floss' -AssetPattern '(?i)windows.*\.zip$'
    Install-ReleaseZip -Name 'die' -Repository 'horsicq/DIE-engine' -AssetPattern '(?i)win64.*portable.*x64\.zip$'
    Install-ReleaseZip -Name 'yara' -Repository 'VirusTotal/yara' -AssetPattern '(?i)win64\.zip$'
    Install-ReleaseZip -Name 'ssdeep' -Repository 'ssdeep-project/ssdeep' -AssetPattern '(?i)win32-binary\.zip$'

    $peframeRoot = Join-Path $InstallRoot 'peframe'
    if ($IncludeLegacyPEframe -and (-not (Test-Path -LiteralPath $peframeRoot) -or $Force)) {
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'Git is required to install PEframe.' }
        if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'Python is required to install PEframe.' }
        if (Test-Path -LiteralPath $peframeRoot) { Remove-Item -LiteralPath $peframeRoot -Recurse -Force }
        git clone --depth 1 https://github.com/guelfoweb/peframe.git $peframeRoot
        if ($LASTEXITCODE -ne 0) { throw 'Unable to clone PEframe.' }
        $peframeVenv = Join-Path $InstallRoot 'peframe-venv'
        if (Test-Path -LiteralPath $peframeVenv) { Remove-Item -LiteralPath $peframeVenv -Recurse -Force }
        python -m venv $peframeVenv
        & (Join-Path $peframeVenv 'Scripts\python.exe') -m pip install --upgrade pip
        & (Join-Path $peframeVenv 'Scripts\python.exe') -m pip install $peframeRoot
        if ($LASTEXITCODE -ne 0) { Write-Warning 'PEframe installation failed; the other tools remain usable.' }
    }

    $paths = [ordered]@{
        CAPA_PATH = Find-Executable (Join-Path $InstallRoot 'capa') @('capa.exe')
        FLOSS_PATH = Find-Executable (Join-Path $InstallRoot 'floss') @('floss.exe')
        DIEC_PATH = Find-Executable (Join-Path $InstallRoot 'die') @('diec.exe')
        YARA_PATH = Find-Executable (Join-Path $InstallRoot 'yara') @('yara64.exe', 'yara.exe')
        SSDEEP_PATH = Find-Executable (Join-Path $InstallRoot 'ssdeep') @('ssdeep.exe')
        PEFRAME_PATH = Find-Executable (Join-Path $InstallRoot 'peframe-venv') @('peframe.exe', 'peframe-script.py')
    }

    $environmentFile = Join-Path $InstallRoot 'sentinel-tools.ps1'
    $lines = @('# Generated by Sentinel Forge. Dot-source this file before starting the backend.')
    foreach ($entry in $paths.GetEnumerator()) {
        if ($entry.Value) {
            $escaped = $entry.Value.Replace("'", "''")
            $lines += "`$env:$($entry.Key) = '$escaped'"
        } else {
            Write-Warning "$($entry.Key) executable was not found after installation."
        }
    }
    Set-Content -LiteralPath $environmentFile -Value $lines -Encoding UTF8
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $InstallRoot 'install-manifest.json') -Encoding UTF8

    Write-Host "`nEnvironment file: $environmentFile" -ForegroundColor Cyan
    Write-Host "Load it with: . '$environmentFile'"
    Write-Host 'Then start Sentinel Forge from the same PowerShell session.'
}
finally {
    if (Test-Path -LiteralPath $downloadRoot) { Remove-Item -LiteralPath $downloadRoot -Recurse -Force }
}
