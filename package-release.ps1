<#
.SYNOPSIS
    Builds a self-contained zip release bundle for deploying pi-win-sandbox to a corporate Windows PC.
#>
[CmdletBinding()]
param(
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not $OutDir) {
    $OutDir = Join-Path $root 'dist'
}

$pkg = Get-Content -Raw -Encoding UTF8 (Join-Path $root 'package.json') | ConvertFrom-Json
$version = if ($pkg.version) { $pkg.version } else { '1.0.0' }
$bundleName = "pi-win-sandbox-v$version"

# Ensure fresh native binary
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'native\build.ps1')
if ($LASTEXITCODE -ne 0) {
    throw "Failed to build native helper (exit=$LASTEXITCODE)"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stageParent = Join-Path $OutDir '.stage'
$stageDir = Join-Path $stageParent $bundleName
if (Test-Path $stageParent) {
    Remove-Item -Recurse -Force $stageParent
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

foreach ($rel in @('package.json', 'README.md', 'install.ps1')) {
    Copy-Item -Force (Join-Path $root $rel) (Join-Path $stageDir $rel)
}
foreach ($sub in @('native', 'bin', 'src', 'test')) {
    $dst = Join-Path $stageDir $sub
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    Copy-Item -Recurse -Force (Join-Path $root "$sub\*") $dst
}

$zipPath = Join-Path $OutDir "$bundleName.zip"
if (Test-Path $zipPath) {
    Remove-Item -Force $zipPath
}

Compress-Archive -Path $stageDir -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $stageParent

$hash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash
Write-Host "Created release bundle: $zipPath" -ForegroundColor Green
Write-Host "SHA256: $hash"
