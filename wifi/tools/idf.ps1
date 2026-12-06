# Invoke the locally selected ESP-IDF without relying on shell activation.
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$settings = Get-Content (Join-Path $projectRoot '.vscode/settings.json') -Raw | ConvertFrom-Json
$idfRoot = $settings.'idf.currentSetup'
if (-not $idfRoot) {
    throw 'Select an ESP-IDF installation using the VS Code ESP-IDF extension first.'
}
$toolsRoot = Join-Path $env:USERPROFILE '.espressif'
$installations = Get-Content (Join-Path $toolsRoot 'esp_idf.json') -Raw | ConvertFrom-Json
$installation = $installations.idfInstalled.PSObject.Properties.Value |
    Where-Object { $_.path -eq $idfRoot } | Select-Object -First 1
if (-not $installation) {
    throw "No registered Python environment found for $idfRoot"
}
$idfPython = $installation.python
$env:IDF_PATH = $idfRoot
$env:IDF_TOOLS_PATH = $toolsRoot
$exports = & $idfPython (Join-Path $idfRoot 'tools/idf_tools.py') export --format key-value
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
foreach ($line in $exports) {
    if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        $key = $Matches[1]
        $value = $Matches[2]
        if ($key -eq 'PATH') { $value = $value.Replace('%PATH%', $env:PATH) }
        [Environment]::SetEnvironmentVariable($key, $value, 'Process')
    }
}
Push-Location $projectRoot
try {
    & $idfPython (Join-Path $idfRoot 'tools/idf.py') @args
    $exitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $exitCode
