param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('status', 'diag', 'local', 'remote', 'both')]
    [string]$Action,

    [Alias('Ip', 'Address')]
    [string]$ServerHost,

    [int]$Port = 0,

    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot -Parent
$boardConfigPath = Join-Path $projectRoot 'main/board_config.h'

if (Test-Path -LiteralPath $boardConfigPath) {
    $boardConfig = Get-Content -LiteralPath $boardConfigPath -Raw
    if ([string]::IsNullOrWhiteSpace($ServerHost) -and
        $boardConfig -match '(?m)^\s*#define\s+ZREL_SERVER_OTA_HOST\s+"([^"]*)"') {
        $ServerHost = $Matches[1].Trim()
    }
    if ($Port -eq 0 -and
        $boardConfig -match '(?m)^\s*#define\s+ZREL_SERVER_OTA_HTTP_PORT\s+(\d+)') {
        $Port = [int]$Matches[1]
    }
}

if ($Port -le 0) {
    $Port = 8080
}

if ([string]::IsNullOrWhiteSpace($ServerHost)) {
    $entered = Read-Host 'Enter Site A LAN IP (tip: set ZREL_SERVER_OTA_HOST in wifi/main/board_config.h to skip this prompt)'
    $ServerHost = if ($null -ne $entered) { $entered.Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($ServerHost)) {
        Write-Error 'Site A LAN IP is required.'
        exit 1
    }
}

$baseUrl = "http://${ServerHost}:${Port}"

function Invoke-RoleBuild {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('server', 'client')]
        [string]$Role
    )

    Write-Host "==> Building $Role firmware..." -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'idf-role.ps1') $Role build
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed for role '$Role' (exit code $LASTEXITCODE)."
    }
}

function Assert-ZrelBinary {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BinPath,

        [Parameter(Mandatory = $true)]
        [byte]$ExpectedRole
    )

    if (-not (Test-Path -LiteralPath $BinPath)) {
        throw "Firmware binary not found: $BinPath"
    }

    $bytes = [System.IO.File]::ReadAllBytes($BinPath)
    $maxBytes = 3 * 1024 * 1024
    if ($bytes.Length -lt 320 -or $bytes.Length -gt $maxBytes) {
        throw "Invalid firmware size ($($bytes.Length) bytes) for $BinPath (expected 320..$maxBytes)."
    }

    if ($bytes[0] -ne 0xE9) {
        throw ("Invalid ESP image magic 0x{0:X2} in $BinPath (expected 0xE9)." -f $bytes[0])
    }

    $chipId = [BitConverter]::ToUInt16($bytes, 12)
    if ($chipId -ne 0x0009) {
        throw ("Unexpected chip_id 0x{0:X4} in $BinPath (expected 0x0009 for ESP32-S3)." -f $chipId)
    }

    $zrelMagic = [BitConverter]::ToUInt32($bytes, 288)
    if ($zrelMagic -ne 0x4C45525A) {
        throw ("Missing ZREL custom app descriptor in $BinPath (got 0x{0:X8} at offset 288)." -f $zrelMagic)
    }

    $roleByte = $bytes[293]
    if ($roleByte -ne $ExpectedRole) {
        throw "Role mismatch in ${BinPath}: found role=$roleByte, expected role=$ExpectedRole."
    }

    $roleLabel = if ($ExpectedRole -eq 1) { 'server' } else { 'client' }
    Write-Host ("==> Verified {0} binary: {1} ({2} bytes, role={3})" -f $roleLabel, $BinPath, $bytes.Length, $roleByte) -ForegroundColor Green
}

function Invoke-HttpGetJson {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseUrl,

        [string]$Endpoint = '/ota/status'
    )

    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        $httpCode = & curl.exe -sS --connect-timeout 5 --max-time 10 -o $tmp -w "%{http_code}" "$BaseUrl$Endpoint"
        $rc = $LASTEXITCODE
        $httpCodeStr = if ($null -ne $httpCode) { ("$httpCode").Trim() } else { '' }
        $body = if (Test-Path -LiteralPath $tmp) { Get-Content -LiteralPath $tmp -Raw } else { '' }

        if ($rc -ne 0) {
            throw "curl.exe failed with exit code $rc while querying $BaseUrl$Endpoint"
        }
        if ($httpCodeStr -ne '200') {
            throw "GET $BaseUrl$Endpoint returned HTTP ${httpCodeStr}: $body"
        }

        $parsed = $body | ConvertFrom-Json
        return [PSCustomObject]@{
            Raw  = $body
            Json = $parsed
        }
    } finally {
        Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    }
}

function Invoke-OtaGetStatus {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseUrl
    )

    return Invoke-HttpGetJson -BaseUrl $BaseUrl -Endpoint '/ota/status'
}

function Invoke-OtaUpload {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $true)]
        [string]$Endpoint,

        [Parameter(Mandatory = $true)]
        [string]$BinPath
    )

    Write-Host "==> Uploading $BinPath to $BaseUrl$Endpoint ..." -ForegroundColor Cyan
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        $httpCode = & curl.exe --progress-bar --connect-timeout 5 --max-time 300 -X POST --data-binary "@$BinPath" -o $tmp -w "%{http_code}" "$BaseUrl$Endpoint"
        $rc = $LASTEXITCODE
        $httpCodeStr = if ($null -ne $httpCode) { ("$httpCode").Trim() } else { '' }
        $body = if (Test-Path -LiteralPath $tmp) { Get-Content -LiteralPath $tmp -Raw } else { '' }

        if (-not [string]::IsNullOrWhiteSpace($body)) {
            Write-Host $body.TrimEnd()
        }

        if ($rc -ne 0) {
            throw "curl.exe upload failed with exit code $rc for $BaseUrl$Endpoint"
        }
        if ($httpCodeStr -ne '200') {
            throw "POST $BaseUrl$Endpoint failed with HTTP $httpCodeStr"
        }
    } finally {
        Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    }
}

$serverBin = Join-Path $projectRoot 'build-server/zrel_wifi.bin'
$clientBin = Join-Path $projectRoot 'build-client/zrel_wifi.bin'

switch ($Action) {
    'status' {
        $st = Invoke-OtaGetStatus -BaseUrl $baseUrl
        $st.Json | ConvertTo-Json -Depth 5
    }

    'diag' {
        $diag = Invoke-HttpGetJson -BaseUrl $baseUrl -Endpoint '/diag'
        $diag.Json | ConvertTo-Json -Depth 6
    }

    'remote' {
        if (-not $SkipBuild) {
            Invoke-RoleBuild -Role 'client'
        }
        Assert-ZrelBinary -BinPath $clientBin -ExpectedRole 2
        Invoke-OtaUpload -BaseUrl $baseUrl -Endpoint '/ota/remote' -BinPath $clientBin
    }

    'local' {
        if (-not $SkipBuild) {
            Invoke-RoleBuild -Role 'server'
        }
        Assert-ZrelBinary -BinPath $serverBin -ExpectedRole 1
        Invoke-OtaUpload -BaseUrl $baseUrl -Endpoint '/ota/local' -BinPath $serverBin
    }

    'both' {
        if (-not $SkipBuild) {
            Invoke-RoleBuild -Role 'client'
            Invoke-RoleBuild -Role 'server'
        }
        Assert-ZrelBinary -BinPath $clientBin -ExpectedRole 2
        Assert-ZrelBinary -BinPath $serverBin -ExpectedRole 1

        Invoke-OtaUpload -BaseUrl $baseUrl -Endpoint '/ota/remote' -BinPath $clientBin

        Write-Host '==> Waiting for Site B (Client) to reboot and reconnect to the TLS-PSK tunnel...' -ForegroundColor Yellow
        Start-Sleep -Seconds 3

        $deadline = (Get-Date).AddSeconds(60)
        $reconnected = $false
        while ((Get-Date) -lt $deadline) {
            try {
                $st = Invoke-OtaGetStatus -BaseUrl $baseUrl
                $rem = $st.Json.remote
                if ($rem -and $rem.tunnel_connected -eq $true -and $rem.fw_info_received -eq $true) {
                    Write-Host ("==> Site B reconnected: partition={0}, version={1}, sha={2}" -f $rem.partition, $rem.version, $rem.elf_sha256) -ForegroundColor Green
                    $reconnected = $true
                    break
                }
            } catch {
                # Transient connection/timeout errors are expected while Site B restarts.
            }
            Start-Sleep -Seconds 2
        }

        if (-not $reconnected) {
            Write-Warning 'Site B did not reconnect within 60 seconds. Aborting before updating Site A (Server).'
            exit 1
        }

        Invoke-OtaUpload -BaseUrl $baseUrl -Endpoint '/ota/local' -BinPath $serverBin
        Write-Host '==> Both Site B and Site A OTA updates completed.' -ForegroundColor Green
    }
}
