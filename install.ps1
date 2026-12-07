<#
.SYNOPSIS
    One-click installer for pi-win-sandbox on Windows (no WSL2 / Docker / MXC / Codex / Admin required).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -AllowDomains "registry.npmjs.org","*.corp.internal"
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:USERPROFILE '.pi\packages\pi-win-sandbox'),
    [ValidateSet('restricted', 'appcontainer')]
    [string]$Mode = 'restricted',
    [switch]$LockPolicy,
    [switch]$InPlace,
    [switch]$Rebuild,
    [switch]$SkipVerify,
    [switch]$KeepBashDefault,
    [string[]]$AllowDomains = @()
)

$ErrorActionPreference = 'Stop'
$sourceRoot = $PSScriptRoot

Write-Host '=== pi-win-sandbox One-Click Installer ===' -ForegroundColor Cyan

# 1. Verify prerequisites
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
    throw 'Node.js was not found on PATH. Please install Node.js 22+ first.'
}
Write-Host "[OK] Node.js: $(& node -v)" -ForegroundColor Green

$piCmd = Get-Command pi -ErrorAction SilentlyContinue
if (-not $piCmd) {
    Write-Host '[WARN] `pi` CLI not found on PATH. Install with: npm install -g @earendil-works/pi-coding-agent' -ForegroundColor Yellow
} else {
    Write-Host "[OK] Pi CLI:  $(& pi --version)" -ForegroundColor Green
}

# 2. Copy package files to target directory (unless -InPlace)
$targetDir = if ($InPlace) { $sourceRoot } else { [System.IO.Path]::GetFullPath($InstallDir) }
$resolvedSource = [System.IO.Path]::GetFullPath($sourceRoot)

if ($targetDir.TrimEnd('\') -ine $resolvedSource.TrimEnd('\')) {
    Write-Host "Installing files to: $targetDir"
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    foreach ($rel in @('package.json', 'README.md', 'install.ps1')) {
        $srcFile = Join-Path $sourceRoot $rel
        if (Test-Path $srcFile) {
            Copy-Item -Force $srcFile (Join-Path $targetDir $rel)
        }
    }
    foreach ($sub in @('native', 'src', 'test', 'bin')) {
        $srcDir = Join-Path $sourceRoot $sub
        if (Test-Path $srcDir) {
            $dstDir = Join-Path $targetDir $sub
            New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
            Copy-Item -Recurse -Force (Join-Path $srcDir '*') $dstDir
        }
    }
} else {
    Write-Host "Using in-place directory: $targetDir"
}

# 3. Build native helper if missing or -Rebuild specified
$helperExe = Join-Path $targetDir 'bin\pi-win-sandbox.exe'
$buildScript = Join-Path $targetDir 'native\build.ps1'
if ($Rebuild -or -not (Test-Path $helperExe)) {
    Write-Host 'Building native Windows sandbox helper with built-in csc.exe...'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $buildScript
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to build pi-win-sandbox.exe (exit=$LASTEXITCODE)"
    }
} else {
    Write-Host "[OK] Native helper present: $helperExe" -ForegroundColor Green
}

# 4. Register package with Pi CLI
if ($piCmd) {
    Write-Host "Registering package with Pi CLI: pi install `"$targetDir`""
    & pi install $targetDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[WARN] `pi install` returned exit code $LASTEXITCODE. You can manually run: pi -e `"$targetDir`"" -ForegroundColor Yellow
    } else {
        Write-Host '[OK] Registered pi-win-sandbox in Pi CLI.' -ForegroundColor Green
    }
}

# 5. Configure native PowerShell tool in ~/.pi/agent/settings.json (unless -KeepBashDefault)
$piAgentDir = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $env:USERPROFILE '.pi\agent' }
New-Item -ItemType Directory -Force -Path $piAgentDir | Out-Null

if (-not $KeepBashDefault) {
    $settingsPath = Join-Path $piAgentDir 'settings.json'
    $settingsObj = @{}
    if (Test-Path $settingsPath) {
        try {
            $raw = Get-Content -Raw -Encoding UTF8 $settingsPath
            if ($raw.Trim()) {
                $parsed = $raw | ConvertFrom-Json
                foreach ($p in $parsed.PSObject.Properties) {
                    $settingsObj[$p.Name] = $p.Value
                }
            }
        } catch {
            Write-Host "[WARN] Could not parse existing $settingsPath; skipping defaultTools update." -ForegroundColor Yellow
            $settingsObj = $null
        }
    }

    if ($null -ne $settingsObj) {
        if (-not $settingsObj.ContainsKey('defaultTools')) {
            if (Test-Path $settingsPath) {
                Copy-Item -Force $settingsPath "$settingsPath.bak"
            }
            $settingsObj['defaultTools'] = @('-bash', '+powershell')
            $settingsObj | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $settingsPath
            Write-Host "[OK] Configured native PowerShell tool in $settingsPath" -ForegroundColor Green
        } else {
            Write-Host "[INFO] $settingsPath already has defaultTools; leaving unchanged."
        }
    }
}

# 6. Write initial policy when -AllowDomains, -LockPolicy, or non-default -Mode is specified
$parsedDomains = @()
foreach ($item in $AllowDomains) {
    foreach ($part in ($item -split ',')) {
        $trimmed = $part.Trim().ToLowerInvariant()
        if ($trimmed -and ($parsedDomains -notcontains $trimmed)) {
            $parsedDomains += $trimmed
        }
    }
}
if ($parsedDomains.Count -gt 0 -or $LockPolicy -or $Mode -ne 'restricted') {
    $cfgPath = Join-Path $piAgentDir 'win-sandbox.json'
    $netMode = if ($Mode -eq 'appcontainer' -or $parsedDomains.Count -eq 0) { 'off' } else { 'allowlist' }
    $cfg = @{
        locked = [bool]$LockPolicy
        global = @{
            mode = $Mode
            networkMode = $netMode
            allowedDomains = @($parsedDomains)
            locked = [bool]$LockPolicy
        }
    }
    if (Test-Path $cfgPath) {
        Copy-Item -Force $cfgPath "$cfgPath.bak"
    }
    $cfg | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $cfgPath
    Write-Host "[OK] Saved sandbox policy (mode=$Mode, net=$netMode, locked=$([bool]$LockPolicy)) to $cfgPath" -ForegroundColor Green
}

# 7. Run security verification test suite
if (-not $SkipVerify) {
    Write-Host "`nRunning security verification tests..." -ForegroundColor Cyan
    Push-Location $targetDir
    try {
        & node .\test\verify.mjs
        if ($LASTEXITCODE -ne 0) {
            throw "Verification test suite failed (exit=$LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
}

Write-Host "`n=== Installation Complete ===" -ForegroundColor Green
Write-Host "Start Pi in any NTFS workspace folder:  pi"
Write-Host "Manage sandbox inside Pi:               /sandbox"
Write-Host "Switch to kernel-offline AppContainer:  /sandbox mode appcontainer"
Write-Host "Allow a corporate registry/domain:      /sandbox allow *.corp.internal"
