$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $PSScriptRoot 'PiWinSandbox.cs'
$binDir = Join-Path $root 'bin'
$outExe = Join-Path $binDir 'pi-win-sandbox.exe'

$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    $csc = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe'
}
if (-not (Test-Path $csc)) {
    throw 'Could not find Windows .NET Framework csc.exe'
}

New-Item -ItemType Directory -Force -Path $binDir | Out-Null

& $csc /nologo /target:exe /platform:anycpu /optimize+ "/out:$outExe" $src
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Built $outExe"
