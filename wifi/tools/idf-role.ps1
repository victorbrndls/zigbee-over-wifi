param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('server', 'client')]
    [string]$Role,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$IdfArgs
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$buildDir = (Join-Path $projectRoot "build-$Role").Replace('\', '/')
$sdkconfigPath = "$buildDir/sdkconfig"
$defaults = "sdkconfig.defaults;sdkconfig.defaults.$Role"

& (Join-Path $PSScriptRoot 'idf.ps1') -B $buildDir "-DSDKCONFIG_DEFAULTS=$defaults" "-DSDKCONFIG=$sdkconfigPath" @IdfArgs
exit $LASTEXITCODE
