param(
    [string]$Policy = "$PSScriptRoot\policy.json",
    [string]$Output = "$PSScriptRoot\portable",
    [string]$PiPackage = "$env:APPDATA\npm\node_modules\@earendil-works\pi-coding-agent"
)
$ErrorActionPreference = 'Stop'
$config = Get-Content -Raw -LiteralPath $Policy | ConvertFrom-Json
$keys = @('workspaceAccess','referenceAccess','modelEndpoint','modelId','apiKeyEnvironment')
if (Compare-Object $keys @($config.PSObject.Properties.Name)) { throw 'Unexpected or missing policy field' }
foreach ($key in $keys) { if ($config.$key -isnot [string]) { throw "Invalid type for $key" } }
if ($config.workspaceAccess -cnotin @('read-only','read-write')) { throw 'Invalid workspaceAccess' }
if ($config.referenceAccess -cnotin @('none','read-only')) { throw 'Invalid referenceAccess' }
if ($config.modelEndpoint) {
    $endpoint = [uri]$config.modelEndpoint
    if ($endpoint.Scheme -ne 'https' -or !$endpoint.Host -or $endpoint.UserInfo -or $endpoint.Query -or $endpoint.Fragment -or !$config.modelId) { throw 'Specify an HTTPS chat completions URL and model ID' }
    if ($config.apiKeyEnvironment -and $config.apiKeyEnvironment -cnotmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw 'Invalid API key environment variable name' }
} elseif ($config.modelId -or $config.apiKeyEnvironment) { throw 'Offline configuration requires empty model fields' }
if (Test-Path -LiteralPath $Output) { throw 'Choose a fresh output directory for every build' }
$cli = Join-Path $PiPackage 'dist\bundle\cli.js'
if (!(Test-Path -LiteralPath $cli -PathType Leaf)) { throw "Missing $cli" }
$node = (Get-Command node.exe -CommandType Application).Source
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$dest = (New-Item -ItemType Directory -Path $Output).FullName
foreach ($name in @('runtime','workspace','reference','state')) { [void](New-Item -ItemType Directory -Path (Join-Path $dest $name)) }
Copy-Item -LiteralPath $node -Destination "$dest\runtime\node.exe"
foreach ($file in "bootstrap.cjs","cmd-tool.mjs","cmd-operations.mjs") {
    Copy-Item -LiteralPath "$PSScriptRoot\$file" -Destination "$dest\runtime"
}
Copy-Item -LiteralPath $PiPackage -Destination "$dest\runtime\pi" -Recurse
& $csc /nologo /target:exe /platform:x64 /optimize+ /r:System.Web.Extensions.dll "/resource:$Policy,policy" "/out:$dest\pi-safe.exe" "$PSScriptRoot\Launcher.cs" "$PSScriptRoot\Native.cs" "$PSScriptRoot\Broker.cs" "$PSScriptRoot\ModelJson.cs"
if ($LASTEXITCODE) { throw 'Launcher compilation failed' }
Copy-Item -LiteralPath "$PSScriptRoot\notices" -Destination "$dest\notices" -Recurse
Copy-Item -LiteralPath "$PSScriptRoot\README.md" -Destination "$dest\README.md"
Write-Output $dest
