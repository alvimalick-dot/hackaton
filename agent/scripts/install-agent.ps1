#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Prepare the demo laptop for the SENTINEL agent: create ProgramData folders,
    apply the Sysmon configuration, and print the run instructions.
.NOTES
    Run once as Administrator, then start the agent from an Admin terminal
    with:  python -m sentinel_agent
#>

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$SysmonConfig = Join-Path $RepoRoot 'agent\sysmon\sentinel-sysmon.xml'

foreach ($dir in @('C:\ProgramData\Sentinel', 'C:\ProgramData\Sentinel\quarantine')) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Write-Host "created $dir"
    }
}

$sysmon = 'C:\Tools\Sysmon\Sysmon64.exe'
if (Test-Path -LiteralPath $sysmon) {
    if (Test-Path -LiteralPath $SysmonConfig) {
        Write-Host "applying Sysmon config $SysmonConfig"
        & $sysmon -accepteula -c $SysmonConfig
    } else {
        Write-Warning "Sysmon config not found at $SysmonConfig"
    }
} else {
    Write-Warning "Sysmon not found at $sysmon. Install it first (docs/05-setup.md 5.4)."
}

Write-Host ''
Write-Host 'Next steps:' -ForegroundColor Green
Write-Host '  1) Enable file auditing:  auditpol /set /subcategory:"File System" /success:enable'
Write-Host '  2) Run the canary setup:  powershell -File agent\scripts\setup-canary.ps1'
Write-Host '  3) Copy .env.example to .env and set SENTINEL_SERVER_URL / SENTINEL_AGENT_TOKEN'
Write-Host '  4) Activate the venv and start:  python -m sentinel_agent'
