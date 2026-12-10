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
$roleOverride = if ($Role -eq 'server') { 1 } else { 2 }

& (Join-Path $PSScriptRoot 'idf.ps1') -B $buildDir '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults' "-DSDKCONFIG=$sdkconfigPath" "-DZREL_ROLE_OVERRIDE=$roleOverride" @IdfArgs
exit $LASTEXITCODE
