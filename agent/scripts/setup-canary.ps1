#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Create the SENTINEL lab folders and fake-secret canary files, then add a
    SACL audit rule so opening them produces Security event 4663.
.NOTES
    Idempotent. Run as Administrator on the demo laptop (docs/07-agent.md 7.4).
#>

$ErrorActionPreference = 'Stop'
$LabRoot = 'C:\SentinelLab'
$CanaryDir = Join-Path $LabRoot 'canary'

foreach ($dir in @($LabRoot, $CanaryDir, (Join-Path $LabRoot 'documents'), (Join-Path $LabRoot 'quarantine-test'))) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Write-Host "created $dir"
    }
}

$canaries = @{
    'passwords.txt'       = @"
# FAKE CANARY FILE - values are not real
bank_login = FAKE-CANARY-user
bank_password = FAKE-CANARY-pass-9f2c
vpn_password = FAKE-CANARY-vpn-1234
"@
    'aws_credentials.txt' = @"
[FAKE-CANARY]
aws_access_key_id = FAKE-CANARY-AKIA000000000000
aws_secret_access_key = FAKE-CANARY-9f2c8e1a4b7d3f60
region = eu-west-1
"@
    'bank_portal.txt'     = @"
# FAKE CANARY FILE
portal = https://example.invalid/bank
account = FAKE-CANARY-000111222
pin = FAKE-CANARY-4321
"@
}

foreach ($name in $canaries.Keys) {
    $path = Join-Path $CanaryDir $name
    Set-Content -LiteralPath $path -Value $canaries[$name] -Encoding UTF8
    Write-Host "wrote $path"
}

# Add an audit rule: Everyone, ReadData, inherited to files/folders, Success.
$acl = Get-Acl -LiteralPath $CanaryDir -Audit
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
    'Everyone',
    [System.Security.AccessControl.FileSystemRights]::ReadData,
    [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AuditFlags]::Success
)
$acl.RemoveAuditRule($rule) | Out-Null
$acl.AddAuditRule($rule)
Set-Acl -LiteralPath $CanaryDir -AclObject $acl

Write-Host ''
Write-Host 'Canary audit rule applied. Verify with:' -ForegroundColor Green
Write-Host '  1) Get-Acl -Path C:\SentinelLab\canary -Audit | Format-List'
Write-Host '  2) notepad C:\SentinelLab\canary\passwords.txt'
Write-Host "  3) Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663} -MaxEvents 3"
