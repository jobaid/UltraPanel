<#
.SYNOPSIS
  Local development runner for UltraPanel's panel-api on Windows.

.DESCRIPTION
  Starts a private PostgreSQL cluster just for development, using the PostgreSQL that is
  already installed (it never touches your installed PostgreSQL service or its data), then
  builds and runs panel-api against it.

  The dev cluster:
    * listens on 127.0.0.1 only, port 55432 by default
    * accepts TLS connections only (self-signed cert), like production
    * uses "trust" auth for user "op": DEVELOPMENT ONLY, never use this setup on a server
    * on PostgreSQL < 18, gets a stand-in uuidv7() (production targets PG 19, which has it built in)

.EXAMPLE
  .\scripts\dev-up.ps1            # start DB (if needed) + run panel-api (Ctrl+C to stop the API)
  .\scripts\dev-up.ps1 -NoRun     # only prepare/start the DB and build
  .\scripts\dev-up.ps1 -Stop      # stop the dev DB
  .\scripts\dev-up.ps1 -Reset     # stop and delete the dev DB, CA and dev node, then start fresh

  To try a node, run .\scripts\dev-node.ps1 in a second terminal (see that script).
#>
[CmdletBinding()]
param(
    [int]$Port = 55432,
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'UltraPanel\dev-pg'),
    [string]$ApiListen = '127.0.0.1:8080',
    [switch]$NoRun,
    [switch]$Stop,
    [switch]$Reset
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Database = 'ultrapanel'
$DbUser = 'op'

function Find-PgBin {
    $candidates = Get-ChildItem 'C:\Program Files\PostgreSQL' -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'bin\pg_ctl.exe') } |
        Sort-Object { [int]($_.Name -replace '\D', '') } -Descending
    if (-not $candidates) { throw 'PostgreSQL not found under C:\Program Files\PostgreSQL. Install PostgreSQL 16 or newer.' }
    return (Join-Path $candidates[0].FullName 'bin')
}

function Find-OpenSSL {
    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in 'C:\Program Files\Git\mingw64\bin\openssl.exe', 'C:\Program Files\Git\usr\bin\openssl.exe') {
        if (Test-Path $p) { return $p }
    }
    throw 'openssl not found. Install Git for Windows (it includes openssl) or add openssl to PATH.'
}

function Invoke-Native([string]$exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { throw "$([IO.Path]::GetFileName($exe)) failed with exit code $LASTEXITCODE" }
}

$PgBin = Find-PgBin
$pgctl = Join-Path $PgBin 'pg_ctl.exe'
$psql = Join-Path $PgBin 'psql.exe'
$LogFile = Join-Path (Split-Path -Parent $DataDir) 'dev-pg.log'
$CADir = Join-Path (Split-Path -Parent $DataDir) 'dev-ca'      # internal CA (dev only)
$NodeDir = Join-Path (Split-Path -Parent $DataDir) 'dev-node'  # used by dev-node.ps1

function Test-Running { & $pgctl status -D $DataDir *> $null; return ($LASTEXITCODE -eq 0) }

if ($Stop -or $Reset) {
    if ((Test-Path $DataDir) -and (Test-Running)) {
        Invoke-Native $pgctl @('stop', '-D', $DataDir, '-m', 'fast', '-w')
    }
    if ($Reset -and (Test-Path $DataDir)) {
        Remove-Item -Recurse -Force $DataDir
        Write-Host "Deleted dev database at $DataDir"
    }
    if ($Reset) {
        # Enrolled nodes and the CA belong to the old database: remove them too.
        foreach ($d in @($CADir, $NodeDir)) {
            if (Test-Path $d) { Remove-Item -Recurse -Force $d; Write-Host "Deleted $d" }
        }
    }
    if ($Stop) { return }
}

# ── 1. create the dev cluster once
if (-not (Test-Path (Join-Path $DataDir 'PG_VERSION'))) {
    Write-Host "Creating dev PostgreSQL cluster in $DataDir (using $PgBin)"
    New-Item -ItemType Directory -Force (Split-Path -Parent $DataDir) | Out-Null
    Invoke-Native (Join-Path $PgBin 'initdb.exe') @('-D', $DataDir, '-U', $DbUser, '--auth=trust', '-E', 'UTF8', '--no-instructions')

    $openssl = Find-OpenSSL
    Invoke-Native $openssl @('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '825',
        '-subj', '/CN=localhost',
        '-keyout', (Join-Path $DataDir 'server.key'),
        '-out', (Join-Path $DataDir 'server.crt'))

    Add-Content -Encoding ascii (Join-Path $DataDir 'postgresql.conf') @"

# ── UltraPanel dev settings
port = $Port
listen_addresses = '127.0.0.1'
ssl = on
"@
    # TLS only, loopback only. No plaintext entries at all.
    Set-Content -Encoding ascii (Join-Path $DataDir 'pg_hba.conf') "hostssl all all 127.0.0.1/32 trust"
}

# ── 2. start it
if (-not (Test-Running)) {
    Write-Host "Starting dev PostgreSQL on 127.0.0.1:$Port (log: $LogFile)"
    Invoke-Native $pgctl @('start', '-D', $DataDir, '-l', $LogFile, '-w')
}

$env:PGSSLMODE = 'require'
$conn = @('-h', '127.0.0.1', '-p', "$Port", '-U', $DbUser, '-v', 'ON_ERROR_STOP=1', '-q', '-t', '-A')

# ── 3. database + uuidv7() stand-in on PG < 18
$exists = & $psql @conn -d postgres -c "SELECT 1 FROM pg_database WHERE datname = '$Database'"
if ($exists -ne '1') {
    Invoke-Native $psql ($conn + @('-d', 'postgres', '-c', "CREATE DATABASE $Database"))
    Write-Host "Created database '$Database'"
}
$ver = [int](& $psql @conn -d $Database -c "SHOW server_version_num")
if ($ver -lt 180000) {
    Invoke-Native $psql ($conn + @('-d', $Database, '-c',
        "CREATE OR REPLACE FUNCTION uuidv7() RETURNS uuid LANGUAGE sql AS 'SELECT gen_random_uuid()'"))
    Write-Host "PostgreSQL $([math]::Floor($ver / 10000)) detected: added a dev stand-in for uuidv7() (built into PG 18+)"
}

# ── 4. build panel-api
Push-Location $ProjectRoot
try {
    Write-Host 'Building panel-api and panel-agent...'
    Invoke-Native 'go' @('build', '-o', 'bin\panel-api.exe', './cmd/panel-api')
    Invoke-Native 'go' @('build', '-o', 'bin\panel-agent.exe', './cmd/panel-agent')
} finally { Pop-Location }

$env:ULTRAPANEL_PG_DSN = "postgres://${DbUser}@127.0.0.1:$Port/${Database}?sslmode=require"
$env:ULTRAPANEL_AUTO_MIGRATE = 'true'
$env:ULTRAPANEL_API_LISTEN = $ApiListen
$env:ULTRAPANEL_COOKIE_SECURE = 'false'   # plain http://127.0.0.1 in dev; production serves HTTPS
$env:ULTRAPANEL_CA_DIR = $CADir
$env:ULTRAPANEL_KEK_FILE = Join-Path $CADir 'kek'   # dev only; production keeps it in /etc/ultrapanel/kek
$env:ULTRAPANEL_PUBLIC_URL = "http://$ApiListen"
# Passkeys need a host name, not an IP: open the panel as http://localhost:<port>.
$UiUrl = "http://localhost:$(($ApiListen -split ':')[-1])"
$env:ULTRAPANEL_UI_URL = $UiUrl
$env:ULTRAPANEL_NAMESERVERS = 'ns1.example.test,ns2.example.test'   # dev placeholders for new DNS zones

$api = Join-Path $ProjectRoot 'bin\panel-api.exe'

# ── 5. first administrator (only if none exists yet; the password is printed once)
Write-Host ''
& $api create-admin -username admin -email admin@localhost -if-none
if ($LASTEXITCODE -ne 0) { throw 'create-admin failed' }

Write-Host ''
Write-Host "Dev database ready:  $($env:ULTRAPANEL_PG_DSN)"
if ($NoRun) {
    Write-Host 'Run the API with:'
    Write-Host "  `$env:ULTRAPANEL_PG_DSN = '$($env:ULTRAPANEL_PG_DSN)'; `$env:ULTRAPANEL_AUTO_MIGRATE = 'true'; `$env:ULTRAPANEL_COOKIE_SECURE = 'false'; `$env:ULTRAPANEL_CA_DIR = '$CADir'; `$env:ULTRAPANEL_KEK_FILE = '$CADir\kek'; `$env:ULTRAPANEL_PUBLIC_URL = 'http://$ApiListen'; `$env:ULTRAPANEL_UI_URL = '$UiUrl'; `$env:ULTRAPANEL_NAMESERVERS = 'ns1.example.test,ns2.example.test'; .\bin\panel-api.exe"
    return
}
Write-Host "Admin panel:         $UiUrl/   (sign in as admin; Ctrl+C to stop)"
Write-Host "Try a node:          add one in Nodes (agent address 127.0.0.1:7443), then in a 2nd terminal:"
Write-Host "                     .\scripts\dev-node.ps1 -Token <join token>"
Write-Host "Stop the database later with: .\scripts\dev-up.ps1 -Stop"
Write-Host ''
& $api
