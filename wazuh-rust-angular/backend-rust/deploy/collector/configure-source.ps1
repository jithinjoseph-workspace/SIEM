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
    .\configure-source.ps1 -Collector wec01 -CollectorAddress 192.168.1.100 ... # no DNS: hosts line
    .\configure-source.ps1 -Remove

  Sets: the subscription manager target (the policy key Windows reads), the WinRM service on
  automatic, NETWORK SERVICE in Event Log Readers (so the Security log can be sent), the audit
  policy (logons, accounts, groups, process starts with command lines), PowerShell script block and
  module logging, larger Security / PowerShell / Sysmon logs (they hold events while a collector is
  away), and the scheduled task "ProVigil forwarding check", which restarts Windows' forwarding
  client when it stays stuck after the collector was away. Prints PROVIGIL_SOURCE {json}.
#>
param(
    [ValidatePattern('^[A-Za-z0-9.-]+$')][string[]]$Collector = @(),
    # without a DNS server: the collectors' fixed addresses, one per -Collector name (hosts file)
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string[]]$CollectorAddress = @(),
    [switch]$Https,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$IssuerCA = '',
    [switch]$NoAuditPolicy,
    [switch]$NoPowerShellLogging,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
$TaskName = 'ProVigil forwarding check'
$Hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$HostsTag = '# ProVigil collector'

# The hosts file with a tagged line per name in $map (name -> address); $map empty removes them.
# Other lines, also hand-written ones for these names, are kept: a hand-written line before ours
# would win, so it is reported instead of changed.
function Set-CollectorHosts([hashtable]$map) {
    $lines = @(if (Test-Path $Hosts) { Get-Content $Hosts })
    $keep = @($lines | Where-Object { $_ -notmatch [regex]::Escape($HostsTag) })
    foreach ($n in $map.Keys) {
        if ($keep | Where-Object { $_ -match "^\s*[0-9a-fA-F.:]+\s+(.*\s)?$([regex]::Escape($n))(\s|$)" }) {
            Write-Host "configure-source: the hosts file already names $n on another line; that line wins" -ForegroundColor Yellow
        }
    }
    $want = $keep + @($map.Keys | Sort-Object | ForEach-Object { "$($map[$_])`t$_`t$HostsTag" })
    if (($want -join "`n") -ne ($lines -join "`n")) {
        Set-Content -Path $Hosts -Value $want -Encoding ASCII
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        return $true
    }
    $false
}
$CheckDir = "$env:ProgramData\ProVigil"
$CheckFile = "$CheckDir\forwarding-check.ps1"

# Installed on the PC and run as SYSTEM every 10 minutes. Windows' forwarding client can stay stuck
# after its collector was away (down, moved, rebuilt): it connects but sends nothing until WinRM
# restarts. This restarts it when the collector answers again, or when forwarding keeps failing
# while the collector answers; at most once an hour. -DryRun prints the decision only.
$CheckScript = @'
param([switch]$DryRun, [switch]$SelfTest)

function Test-NeedsRestart($Reachable, $WasReachable, $ProblemAgeMin, $SinceRestartMin) {
    if (-not $Reachable) { return $false }           # nothing to gain while the collector is away
    if ($SinceRestartMin -lt 60) { return $false }    # at most once an hour
    if ($WasReachable -eq $false) { return $true }    # it came back
    return ($null -ne $ProblemAgeMin -and $ProblemAgeMin -le 30)   # failing while it answers
}

if ($SelfTest) {
    $cases = @(
        @($false, $false, 5, 999, $false), @($true, $false, $null, 999, $true), @($true, $true, $null, 999, $false),
        @($true, $true, 10, 999, $true), @($true, $true, 10, 20, $false), @($true, $true, 45, 999, $false),
        @($true, $null, $null, 999, $false), @($true, $false, $null, 30, $false))
    foreach ($c in $cases) {
        $got = Test-NeedsRestart $c[0] $c[1] $c[2] $c[3]
        if ($got -ne $c[4]) { Write-Output "FAIL $($c -join ',') -> $got"; exit 1 }
    }
    Write-Output "self-test ok ($($cases.Count) cases)"; exit 0
}

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$stateFile = Join-Path $dir 'forwarding-check.json'
$logFile = Join-Path $dir 'forwarding-check.log'
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
if (-not (Test-Path $key)) { exit 0 }

$targets = (Get-ItemProperty $key).PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object {
    if ($_.Value -match 'Server=https?://([^:/,]+):(\d+)') { [pscustomobject]@{ Host = $Matches[1]; Port = [int]$Matches[2] } }
}
$reachable = $false
foreach ($t in $targets) {
    $c = New-Object Net.Sockets.TcpClient
    try { if ($c.ConnectAsync($t.Host, $t.Port).Wait(3000) -and $c.Connected) { $reachable = $true } } catch {} finally { $c.Dispose() }
    if ($reachable) { break }
}

$state = $null
if (Test-Path $stateFile) { try { $state = Get-Content $stateFile -Raw | ConvertFrom-Json } catch {} }
$was = if ($state) { [bool]$state.reachable } else { $null }
$last = if ($state -and $state.restarted) { [datetime]$state.restarted } else { [datetime]::MinValue }
$sinceRestart = ((Get-Date) - $last).TotalMinutes

# the newest forwarding event: an error or warning means the client is failing now
$e = Get-WinEvent -LogName 'Microsoft-Windows-Forwarding/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue
$problemAge = if ($e -and $e.Level -in 2, 3) { ((Get-Date) - $e.TimeCreated).TotalMinutes } else { $null }

$restart = Test-NeedsRestart $reachable $was $problemAge $sinceRestart
$why = if ($was -eq $false) { 'the collector answers again' } else { "forwarding error $($e.Id)" }
if ($DryRun) { Write-Output "reachable=$reachable was=$was problemAgeMin=$problemAge sinceRestartMin=$([int]$sinceRestart) restart=$restart"; exit 0 }
if ($restart) {
    Restart-Service WinRM -Force
    $last = Get-Date
    if ((Test-Path $logFile) -and (Get-Item $logFile).Length -gt 100KB) { Remove-Item $logFile }
    Add-Content $logFile "$(Get-Date -Format s) restarted the forwarding client (WinRM): $why"
}
@{ reachable = $reachable; restarted = if ($last -gt [datetime]::MinValue) { $last.ToString('o') } else { $null } } | ConvertTo-Json | Set-Content $stateFile
'@

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'configure-source: run as administrator' -ForegroundColor Red; exit 4 }

function Done([string]$outcome, [string]$detail) {
    $r = [ordered]@{ computer = $env:COMPUTERNAME; outcome = $outcome; detail = $detail }
    Write-Output "PROVIGIL_SOURCE $($r | ConvertTo-Json -Compress)"
    exit 0
}

if ($Remove) {
    Remove-Item -Path $Key -Recurse -Force -ErrorAction SilentlyContinue
    Set-CollectorHosts @{} | Out-Null
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -Path $CheckDir -Recurse -Force -ErrorAction SilentlyContinue
    & gpupdate /target:computer /force | Out-Null
    Restart-Service WinRM -ErrorAction SilentlyContinue
    Done 'removed' 'this computer no longer forwards to a ProVigil collector'
}

if (-not $Collector) { Write-Host 'configure-source: -Collector is needed' -ForegroundColor Red; exit 3 }
if ($Https -and -not $IssuerCA) { Write-Host 'configure-source: -Https needs -IssuerCA' -ForegroundColor Red; exit 3 }
if ($CollectorAddress -and $CollectorAddress.Count -ne $Collector.Count) { Write-Host 'configure-source: -CollectorAddress needs one address per -Collector name' -ForegroundColor Red; exit 3 }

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

# 1a. no DNS server: the collectors' names in the hosts file
if ($CollectorAddress) {
    $map = @{}
    for ($i = 0; $i -lt $Collector.Count; $i++) { $map[$Collector[$i]] = $CollectorAddress[$i] }
    if (Set-CollectorHosts $map) { $changed += 'hosts file' }
}

# 1b. certificates (workgroups): the CA trusted, a machine certificate of it with Client
# Authentication, and its private key readable by NETWORK SERVICE (forwarding runs as it)
if ($Https) {
    if (-not (Test-Path "Cert:\LocalMachine\Root\$IssuerCA")) { Write-Host "configure-source: CA $IssuerCA not in Local Computer\Trusted Root" -ForegroundColor Red; exit 5 }
    $ca = Get-Item "Cert:\LocalMachine\Root\$IssuerCA"
    $mine = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.HasPrivateKey -and $_.Issuer -eq $ca.Subject -and $_.NotAfter -gt (Get-Date) -and
        ($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.2' })
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $mine) { Write-Host "configure-source: no machine certificate of CA $IssuerCA with Client Authentication in Local Computer\Personal" -ForegroundColor Red; exit 5 }
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($mine)
    $file = if ($key -is [Security.Cryptography.RSACng]) { "$env:ProgramData\Microsoft\Crypto\Keys\$($key.Key.UniqueName)" }
            else { "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys\$($key.CspKeyContainerInfo.UniqueKeyContainerName)" }
    $acl = Get-Acl $file
    $ns = New-Object Security.Principal.SecurityIdentifier('S-1-5-20')
    if (-not ($acl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -eq $ns })) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($ns, 'Read', 'Allow')))
        Set-Acl $file $acl
        $changed += 'certificate key readable'
    }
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

# 6. logs Windows ships turned off: nothing to forward from them otherwise
foreach ($log in @('Microsoft-Windows-TaskScheduler/Operational')) {
    if ((& wevtutil gl $log) -match 'enabled:\s+false') { & wevtutil sl $log /e:true; $changed += "$log on" }
}

# 7. self repair: the forwarding check above, as SYSTEM every 10 minutes and at startup, in a
# folder only SYSTEM and administrators can change (it runs as SYSTEM)
$noted = @()
New-Item -ItemType Directory -Path $CheckDir -Force | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -Path $CheckDir -AclObject $acl
if (-not (Test-Path $CheckFile) -or (Get-Content $CheckFile -Raw) -ne $CheckScript) {
    Set-Content -Path $CheckFile -Value $CheckScript -Encoding UTF8 -NoNewline
    $noted += 'forwarding check'
}
if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$CheckFile`""
    $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)))
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers -User 'SYSTEM' -RunLevel Highest -Settings $settings | Out-Null
    $noted += 'forwarding check task'
}

# 8. logs that hold events while a collector is away (days on a normal PC): raised, never lowered;
# a size Group Policy enforces wins
foreach ($l in @(@('Security', 512MB), @('Microsoft-Windows-PowerShell/Operational', 128MB), @('Microsoft-Windows-Sysmon/Operational', 256MB))) {
    try {
        $cfg = & wevtutil gl $l[0] 2>$null
        $m = [regex]::Match(($cfg -join "`n"), 'maxSize:\s+(\d+)')
        if ($m.Success -and [int64]$m.Groups[1].Value -lt $l[1]) {
            & wevtutil sl $l[0] "/ms:$($l[1])" 2>$null
            if ($LASTEXITCODE -eq 0) { $noted += "$($l[0]) log $($l[1] / 1MB) MB" }
        }
    } catch {}
}

# the forwarding client picks up a new target or group membership after a WinRM restart
if ($changed) { Restart-Service WinRM -Force }
$all = $changed + $noted
Done 'configured' ($(if ($all) { 'changed: ' + ($all -join ', ') } else { 'already set' }))
