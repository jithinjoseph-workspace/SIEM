<#
.SYNOPSIS
  Points this Windows PC or server at a ProVigil Windows collector (Windows Event Forwarding).
  Nothing of ProVigil is installed: Windows itself sends the event logs.

.DESCRIPTION
  Use it as a Group Policy computer startup script (domain: every PC of the OU, at boot, as SYSTEM)
  or by hand as administrator (workgroups). Running it again changes nothing that is already set.

    .\configure-source.ps1 -Collector wec01.corp.local
    .\configure-source.ps1 -Collector wec01.corp.local,wec02.corp.local      # a pair: both get the events
    .\configure-source.ps1 -Collector wec01 -Https -IssuerCA <CA thumbprint> # workgroup, certificates
    .\configure-source.ps1 -Remove

  Sets: the subscription manager target (the policy key Windows reads), the WinRM service on
  automatic, NETWORK SERVICE in Event Log Readers (so the Security log can be sent), the audit
  policy (logons, accounts, groups, process starts with command lines), PowerShell script block and
  module logging. Prints PROVIGIL_SOURCE {json}.
#>
param(
    [ValidatePattern('^[A-Za-z0-9.-]+$')][string[]]$Collector = @(),
    [switch]$Https,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$IssuerCA = '',
    [switch]$NoAuditPolicy,
    [switch]$NoPowerShellLogging,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'configure-source: run as administrator' -ForegroundColor Red; exit 4 }

function Done([string]$outcome, [string]$detail) {
    $r = [ordered]@{ computer = $env:COMPUTERNAME; outcome = $outcome; detail = $detail }
    Write-Output "PROVIGIL_SOURCE $($r | ConvertTo-Json -Compress)"
    exit 0
}

if ($Remove) {
    Remove-Item -Path $Key -Recurse -Force -ErrorAction SilentlyContinue
    & gpupdate /target:computer /force | Out-Null
    Restart-Service WinRM -ErrorAction SilentlyContinue
    Done 'removed' 'this computer no longer forwards to a ProVigil collector'
}

if (-not $Collector) { Write-Host 'configure-source: -Collector is needed' -ForegroundColor Red; exit 3 }
if ($Https -and -not $IssuerCA) { Write-Host 'configure-source: -Https needs -IssuerCA' -ForegroundColor Red; exit 3 }

# 1. the targets (one value per collector, named 1, 2, ...)
$want = @()
foreach ($c in $Collector) {
    $want += if ($Https) { "Server=https://${c}:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=$IssuerCA" } else { "Server=http://${c}:5985/wsman/SubscriptionManager/WEC,Refresh=60" }
}
$have = @()
if (Test-Path $Key) { $p = Get-ItemProperty $Key; $have = @($p.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | Sort-Object Name | ForEach-Object { $_.Value }) }
$changed = @()
if (($have -join '|') -ne ($want -join '|')) {
    Remove-Item -Path $Key -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -Path $Key -Force | Out-Null
    for ($i = 0; $i -lt $want.Count; $i++) { New-ItemProperty -Path $Key -Name "$($i + 1)" -Value $want[$i] -PropertyType String -Force | Out-Null }
    $changed += 'target'
}

# 2. WinRM on (the forwarding client runs inside it)
if ((Get-Service WinRM).StartType -ne 'Automatic') { Set-Service WinRM -StartupType Automatic; $changed += 'WinRM automatic' }
if ((Get-Service WinRM).Status -ne 'Running') { Start-Service WinRM }

# 3. NETWORK SERVICE may read the Security log: member of Event Log Readers (S-1-5-32-573)
$readers = Get-LocalGroupMember -SID 'S-1-5-32-573' -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq 'S-1-5-20' }
if (-not $readers) { Add-LocalGroupMember -SID 'S-1-5-32-573' -Member 'S-1-5-20'; $changed += 'Event Log Readers' }

# 4. audit policy (by GUID: names are translated in non-English Windows)
if (-not $NoAuditPolicy) {
    $sets = @(
        @('{0CCE923F-69AE-11D9-BED3-505054503030}', $true, $true),   # credential validation
        @('{0CCE9215-69AE-11D9-BED3-505054503030}', $true, $true),   # logon
        @('{0CCE9217-69AE-11D9-BED3-505054503030}', $false, $true),  # account lockout
        @('{0CCE9235-69AE-11D9-BED3-505054503030}', $true, $true),   # user accounts
        @('{0CCE9237-69AE-11D9-BED3-505054503030}', $true, $false),  # security groups
        @('{0CCE922B-69AE-11D9-BED3-505054503030}', $true, $false),  # process creation
        @('{0CCE922F-69AE-11D9-BED3-505054503030}', $true, $false),  # audit policy change
        @('{0CCE9227-69AE-11D9-BED3-505054503030}', $true, $true))   # other object access (tasks)
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
    foreach ($s in $sets) {
        $a = @('/set', "/subcategory:$($s[0])"); if ($s[1]) { $a += '/success:enable' }; if ($s[2]) { $a += '/failure:enable' }
        & auditpol @a | Out-Null
    }
    $k = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; New-Item -Path $k -Force | Out-Null
    Set-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
}

# 5. PowerShell logging
if (-not $NoPowerShellLogging) {
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    New-Item -Path "$k\ScriptBlockLogging" -Force | Out-Null; Set-ItemProperty -Path "$k\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord
    New-Item -Path "$k\ModuleLogging\ModuleNames" -Force | Out-Null; Set-ItemProperty -Path "$k\ModuleLogging" -Name EnableModuleLogging -Value 1 -Type DWord
    Set-ItemProperty -Path "$k\ModuleLogging\ModuleNames" -Name '*' -Value '*'
}

# the forwarding client picks up a new target or group membership after a WinRM restart
if ($changed) { Restart-Service WinRM -Force }
Done 'configured' ($(if ($changed) { 'changed: ' + ($changed -join ', ') } else { 'already set' }))
