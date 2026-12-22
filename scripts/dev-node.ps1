<#
.SYNOPSIS
  Runs a development node agent (panel-agent) on this Windows machine, in DRY-RUN mode.

.DESCRIPTION
  Use it to try node enrollment and change delivery without a Linux server:
    1. Start the panel:  .\scripts\dev-up.ps1
    2. In the panel, go to Nodes and add a node with Agent address 127.0.0.1:7443.
       Copy the join token it shows.
    3. In a second terminal:  .\scripts\dev-node.ps1 -Token <join token>

  The agent enrolls once (it creates its own key and gets a certificate from the panel),
  then serves on 127.0.0.1:7443. The panel marks the node "ready" within seconds and
  delivers queued account changes to it.

  DRY RUN: on Windows the agent only logs the Linux commands it would run (useradd,
  systemctl, xfs_quota, ...). Nothing on this machine is changed.

.EXAMPLE
  .\scripts\dev-node.ps1 -Token opj1.xxxx.yyyy   # enroll, then serve
  .\scripts\dev-node.ps1                         # serve again later (already enrolled)
  .\scripts\dev-node.ps1 -Reset                  # forget the enrollment
#>
[CmdletBinding()]
param(
    [string]$Token,
    [string]$Master = 'http://127.0.0.1:8080',
    [string]$Listen = '127.0.0.1:7443',
    [string]$Dir = (Join-Path $env:LOCALAPPDATA 'UltraPanel\dev-node'),
    [switch]$Reset
)
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot

if ($Reset) {
    if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir; Write-Host "Deleted $Dir" }
    return
}

Push-Location $ProjectRoot
try {
    Write-Host 'Building panel-agent...'
    & go build -o bin\panel-agent.exe ./cmd/panel-agent
    if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
} finally { Pop-Location }
$agent = Join-Path $ProjectRoot 'bin\panel-agent.exe'

$env:ULTRAPANEL_AGENT_DIR = Join-Path $Dir 'identity'
$env:ULTRAPANEL_STATE_DIR = Join-Path $Dir 'state'
$env:ULTRAPANEL_AGENT_LISTEN = $Listen
$env:ULTRAPANEL_AGENT_DRYRUN = 'true'
$env:ULTRAPANEL_MYSQL_SOCKET = Join-Path $Dir 'no-percona-on-windows.sock'
$env:ULTRAPANEL_TENANT_ROOT = '/srv/tenants'

# From here on the agent's log lines go to stderr. Windows PowerShell 5.1 would turn
# those into terminating errors under 'Stop' when output is redirected, so check exit codes instead.
$ErrorActionPreference = 'Continue'
$enrolled = Test-Path (Join-Path $env:ULTRAPANEL_AGENT_DIR 'node.json')
if ($Token) {
    $enrollArgs = @('enroll', '-master', $Master, '-token', $Token)
    if ($Master.StartsWith('http://')) { $enrollArgs += '-insecure-http' }  # local dev only
    if ($enrolled) { $enrollArgs += '-force' }
    & $agent @enrollArgs
    if ($LASTEXITCODE -ne 0) { throw 'enrollment failed (see the message above)' }
} elseif (-not $enrolled) {
    Write-Error -ErrorAction Stop 'Not enrolled yet. Add a node in the panel (agent address 127.0.0.1:7443) and run: .\scripts\dev-node.ps1 -Token <join token>'
}

Write-Host ''
Write-Host "Node agent on $Listen (dry run). The panel should show the node as ready within seconds."
Write-Host 'Ctrl+C to stop.'
Write-Host ''
& $agent serve
exit $LASTEXITCODE
