<#
.SYNOPSIS
  Creates the Group Policy that points a domain's computers at the ProVigil Windows collector(s)
  (specs/provigil-collector-ova.md, P1). Nothing of ProVigil is installed on the computers.

.DESCRIPTION
  Run once, as a Domain Admin, on a domain controller (or a PC with the Group Policy Management
  tools), from the unpacked collector kit:

    .\new-collector-gpo.ps1 -Collector wec01.corp.local -LinkTo "OU=Workstations,DC=corp,DC=local"
    .\new-collector-gpo.ps1 -Collector wec01.corp.local,wec02.corp.local -LinkTo "OU=PCs,DC=corp,DC=local","OU=Servers,DC=corp,DC=local"

  It creates (or updates) the Group Policy object "ProVigil event forwarding" with one computer
  startup script: configure-source.ps1 of this kit, copied into the policy, run with
  -Collector <names>. At its next start every computer of the linked OUs then sets: the collector
  target, WinRM, Event Log Readers for NETWORK SERVICE, the audit policy (process starts with
  command lines, logons, accounts) and PowerShell logging. Computers start sending within minutes
  of that boot. Running it again updates the script and the collector names.

  The collector itself must be in the domain (install-collector.ps1 without -Https).
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]+$')][string[]]$Collector,
    # OUs (distinguished names) to link the policy to; none: created but not linked
    [string[]]$LinkTo = @(),
    [string]$Name = 'ProVigil event forwarding',
    # passed on to configure-source.ps1
    [switch]$NoAuditPolicy,
    [switch]$NoPowerShellLogging
)

$ErrorActionPreference = 'Stop'
function Log([string]$m) { Write-Host "$(Get-Date -Format s) $m" }

$src = Join-Path $PSScriptRoot 'configure-source.ps1'
if (-not (Test-Path $src)) { $src = Join-Path $PSScriptRoot 'collector\configure-source.ps1' }
if (-not (Test-Path $src)) { throw 'configure-source.ps1 not found next to this script' }
Import-Module GroupPolicy

$gpo = Get-GPO -Name $Name -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $Name -Comment 'ProVigil: Windows Event Forwarding to the ProVigil collector (startup script configure-source.ps1)'; Log "policy '$Name' created" }
else { Log "policy '$Name' exists: updating it" }
$domain = $gpo.DomainName
$id = "{$($gpo.Id.ToString().ToUpper())}"
$root = "\\$domain\SYSVOL\$domain\Policies\$id"
$scripts = Join-Path $root 'Machine\Scripts'
$startup = Join-Path $scripts 'Startup'
New-Item -ItemType Directory -Path $startup -Force | Out-Null
Copy-Item $src (Join-Path $startup 'configure-source.ps1') -Force

# a plain startup script running PowerShell with Bypass: works whatever the computers' execution policy
$params = "-NoProfile -ExecutionPolicy Bypass -File `"$startup\configure-source.ps1`" -Collector $($Collector -join ',')"
if ($NoAuditPolicy) { $params += ' -NoAuditPolicy' }
if ($NoPowerShellLogging) { $params += ' -NoPowerShellLogging' }
$ini = Join-Path $scripts 'scripts.ini'
if (Test-Path $ini) { (Get-Item $ini -Force).Attributes = 'Normal' }
# Windows reads scripts.ini as UTF-16 LE, hidden
[IO.File]::WriteAllText($ini, "`r`n[Startup]`r`n0CmdLine=powershell.exe`r`n0Parameters=$params`r`n", [Text.Encoding]::Unicode)
(Get-Item $ini -Force).Attributes = 'Hidden'

# the policy must name the Scripts extension (and its editor), and its version must go up, or the
# computers never run the script; machine version is the low 16 bits
$ad = [ADSI]"LDAP://$($gpo.Path)"
$scriptsCse = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
$ext = [string]$ad.gPCMachineExtensionNames.Value
if ($ext -notlike "*$scriptsCse*") {
    # entries sorted by extension GUID, as the editor writes them
    $all = @([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object Value) + $scriptsCse | Sort-Object -Unique
    $ad.Put('gPCMachineExtensionNames', ($all -join ''))
}
$version = [int]$ad.versionNumber.Value
$version = ($version -band 0xFFFF0000) -bor ((($version -band 0xFFFF) + 1) -band 0xFFFF)
$ad.Put('versionNumber', $version)
$ad.SetInfo()
$gpt = Join-Path $root 'GPT.INI'
$text = if (Test-Path $gpt) { [IO.File]::ReadAllText($gpt) } else { "[General]`r`n" }
$text = if ($text -match '(?m)^Version=\d+') { $text -replace '(?m)^Version=\d+', "Version=$version" } else { $text.TrimEnd() + "`r`nVersion=$version`r`n" }
[IO.File]::WriteAllText($gpt, $text, [Text.Encoding]::ASCII)
Log "startup script set: configure-source.ps1 -Collector $($Collector -join ',') (policy version $version)"

foreach ($ou in $LinkTo) {
    $linked = (Get-GPInheritance -Target $ou).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id }
    if ($linked) { Log "already linked to $ou" } else { New-GPLink -Guid $gpo.Id -Target $ou -LinkEnabled Yes | Out-Null; Log "linked to $ou" }
}
if (-not $LinkTo) { Log "not linked yet: link '$Name' to the OUs of the computers (Group Policy Management, or -LinkTo)" }
Log 'done: computers of the linked OUs start forwarding after their next restart'
