<#
.SYNOPSIS
  Turns this Windows Server into a ProVigil Windows collector (specs/provigil-collector-ova.md, W1).

.DESCRIPTION
  Windows PCs and servers send their event logs here with Windows Event Forwarding (built into
  Windows); the ProVigil agent, in collector mode, reads them from the Forwarded Events log and
  sends them to ProVigil. Nothing is installed on the PCs (configure-source.ps1 points them here).

  Run as administrator, on the customer's licensed Windows Server 2019 / 2022 / 2025, from the
  unpacked collector kit (deploy.json, ca.pem, windows\provigil-agent.exe, install-provigil.ps1):

    .\install-collector.ps1                                    # domain: Kerberos over HTTP 5985
    .\install-collector.ps1 -Https -CertThumbprint <thumb> -IssuerCA <CA thumbprint>   # workgroups
    .\install-collector.ps1 -SourceNetworks 10.1.0.0/16,10.2.0.0/16
    .\install-collector.ps1 -Uninstall

  What it does:
    1. WinRM listener (HTTP 5985, or HTTPS 5986 with -Https) and the Windows Event Collector service;
    2. the URL permissions newer Windows Server needs when WinRM and the collector service run apart
       (without them the collector receives nothing; Microsoft's known issue);
    3. the ProVigil subscriptions (security baseline or -FullSecurityLog, System, PowerShell, Sysmon,
       Defender, scheduled tasks and BITS, remote desktop, WMI, code integrity, AppLocker, firewall);
    4. the Forwarded Events log size (-ForwardedLogGB, default 4) and the firewall rule;
    5. the ProVigil agent (install-provigil.ps1 of the kit), then collector mode in its settings.
#>
param(
    [string]$Kit = $PSScriptRoot,
    [switch]$Https,
    # this server's certificate for HTTPS (Local Computer\Personal store)
    [ValidatePattern('^[0-9A-Fa-f]{0,40}$')][string]$CertThumbprint = '',
    # CA(s) whose machine certificates workgroup PCs show (HTTPS only)
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string[]]$IssuerCA = @(),
    # the CA publishes no revocation list (a lab or home-made CA): without this the PCs' certificates
    # are ignored and they get "access denied"; never needed with a company CA
    [switch]$NoRevocationCheck,
    # who may connect to the collector port: 'Any', 'LocalSubnet' or networks (10.1.0.0/16)
    [string[]]$SourceNetworks = @('Any'),
    [ValidateRange(1, 64)][int]$ForwardedLogGB = 4,
    # forward the whole Security log instead of the ProVigil list of event IDs
    [switch]$FullSecurityLog,
    # also receive syslog on this collector (normally the Linux collector does that)
    [switch]$Syslog,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$Dir = "${env:ProgramFiles(x86)}\ProVigil Agent"
$Prefix = 'ProVigil-'
$Rule = 'ProVigil Windows collector'

function Log([string]$m) { Write-Host "$(Get-Date -Format s) $m" }
function Fail([string]$m) { Write-Host "install-collector: $m" -ForegroundColor Red; exit 1 }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Fail 'run as administrator' }

function Subscriptions { (& wecutil es 2>$null) | Where-Object { $_ -like "$Prefix*" } }

if ($Uninstall) {
    foreach ($s in Subscriptions) { & wecutil ds $s | Out-Null; Log "subscription $s removed" }
    Remove-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue
    if (Get-LocalUser -Name 'provigil-wef' -ErrorAction SilentlyContinue) {
        Get-ChildItem WSMan:\localhost\ClientCertificate -ErrorAction SilentlyContinue |
            Where-Object { (Get-Item "$($_.PSPath)\UserName" -ErrorAction SilentlyContinue).Value -eq 'provigil-wef' } |
            Remove-Item -Recurse -Force
        Remove-LocalUser -Name 'provigil-wef'
    }
    $inst = Join-Path $Kit 'install-provigil.ps1'
    if (Test-Path $inst) { & powershell -NoProfile -ExecutionPolicy Bypass -File $inst -Uninstall | Out-Null }
    Log 'ProVigil Windows collector removed (WinRM and the Event Collector service are left on)'
    exit 0
}

if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) {
    Log 'warning: this is not a Windows Server; Windows Event Collector works, but a server is recommended'
}
if ($Https -and -not $CertThumbprint) { Fail '-Https needs -CertThumbprint (this server''s certificate)' }
if ($Https -and -not $IssuerCA) { Fail '-Https needs -IssuerCA (the CA of the PCs'' machine certificates)' }

# ---------------------------------------------------------------- 1. WinRM and the collector service
Log 'WinRM and the Windows Event Collector service'
# workgroup servers are often on a Public network; quickconfig refuses those without the skip
Set-WSManQuickConfig -SkipNetworkProfileCheck -Force | Out-Null
if ($Https) {
    $cert = Get-Item "Cert:\LocalMachine\My\$CertThumbprint" -ErrorAction SilentlyContinue
    if (-not $cert) { Fail "certificate $CertThumbprint not in Local Computer\Personal" }
    foreach ($ca in $IssuerCA) {
        if (-not (Test-Path "Cert:\LocalMachine\Root\$ca")) { Fail "CA $ca not in Local Computer\Trusted Root Certification Authorities (import the CA certificate first)" }
    }
    $have = Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' }
    if (-not $have) { New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $CertThumbprint -Force | Out-Null }

    # PCs outside a domain log in with their machine certificate: WinRM must accept certificates and
    # map every certificate of the CA to one local account (Microsoft: non-domain event sources)
    Set-Item WSMan:\localhost\Service\Auth\Certificate -Value $true
    $user = 'provigil-wef'
    Add-Type -AssemblyName System.Web
    $plain = [System.Web.Security.Membership]::GeneratePassword(32, 6)
    $secret = ConvertTo-SecureString $plain -AsPlainText -Force
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { Set-LocalUser -Name $user -Password $secret -PasswordNeverExpires $true }
    else { New-LocalUser -Name $user -Password $secret -PasswordNeverExpires -AccountNeverExpires -Description 'ProVigil: event forwarding certificate logins' | Out-Null }
    # the mapped account must be a local administrator for the subscription manager to accept it
    if (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.Name -like "*\$user" })) { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user }
    $cred = New-Object System.Management.Automation.PSCredential($user, $secret)
    Get-ChildItem WSMan:\localhost\ClientCertificate -ErrorAction SilentlyContinue |
        Where-Object { $k = $_.Keys -match '^Issuer=' | Select-Object -First 1; $k -and $IssuerCA -contains $k.Substring(7) } |
        Remove-Item -Recurse -Force
    foreach ($ca in $IssuerCA) { New-Item -Path WSMan:\localhost\ClientCertificate -Subject '*' -URI '*' -Issuer $ca -Credential $cred -Force | Out-Null }
    Log "certificate logins: CA $($IssuerCA -join ', ') mapped to local account $user"
}
& wecutil qc /q | Out-Null
Set-Service -Name Wecsvc -StartupType Automatic
Start-Service Wecsvc

# ---------------------------------------------------------------- 2. URL permissions for both services
# Server 2016 and later run WinRM and the collector service in separate processes; http.sys must
# let both service SIDs use the WS-Management URL, or forwarded events never arrive.
function ServiceSid([string]$name) {
    $line = (& sc.exe showsid $name) | Where-Object { $_ -match 'S-1-5-80-[0-9-]+' } | Select-Object -First 1
    if ($line -match '(S-1-5-80-[0-9-]+)') { $Matches[1] } else { Fail "no service SID for $name" }
}
$sddl = "D:(A;;GX;;;$(ServiceSid 'WinRM'))(A;;GX;;;$(ServiceSid 'Wecsvc'))"
foreach ($url in @('http://+:5985/wsman/', 'https://+:5986/wsman/')) {
    & netsh http delete urlacl url=$url 2>$null | Out-Null
    & netsh http add urlacl url=$url sddl=$sddl | Out-Null
}
Restart-Service WinRM
Restart-Service Wecsvc

# ---------------------------------------------------------------- 3. subscriptions
# XPath per subscription; Windows limits how many conditions one Select has, so lists are split
$security = @(
    '*[System[(EventID=1102 or EventID=4616 or EventID=4719 or EventID=4739 or EventID=4964)]]',
    '*[System[EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4648 or EventID=4672 or EventID=4688 or EventID=4697]]',
    '*[System[(EventID&gt;=4698 and EventID&lt;=4702) or (EventID&gt;=4720 and EventID&lt;=4738) or EventID=4740 or (EventID&gt;=4741 and EventID&lt;=4743)]]',
    '*[System[(EventID&gt;=4754 and EventID&lt;=4758) or EventID=4767 or (EventID&gt;=4768 and EventID&lt;=4771) or EventID=4776 or EventID=4778 or EventID=4779]]',
    '*[System[EventID=4798 or EventID=4799 or (EventID&gt;=4946 and EventID&lt;=4950) or (EventID&gt;=5136 and EventID&lt;=5141)]]'
)
$subs = [ordered]@{
    'Security'   = @{ d = 'Logons, accounts and groups, privileges, policy changes, process starts, services, tasks, Kerberos, directory changes, log cleared'; q = ($security | ForEach-Object { "<Select Path=`"Security`">$_</Select>" }) -join '' }
    'System'     = @{ d = 'Service installs and changes, shutdowns, log cleared'; q = '<Select Path="System">*[System[(EventID=104 or EventID=1074 or EventID=6005 or EventID=6006 or EventID=6008 or EventID=7030 or EventID=7040 or EventID=7045)]]</Select>' }
    'PowerShell' = @{ d = 'PowerShell script blocks and modules'; q = '<Select Path="Microsoft-Windows-PowerShell/Operational">*[System[(EventID=4103 or EventID=4104)]]</Select><Select Path="Windows PowerShell">*[System[(EventID=400 or EventID=403 or EventID=600 or EventID=800)]]</Select>' }
    'Sysmon'     = @{ d = 'Sysmon (computers that run it)'; q = '<Select Path="Microsoft-Windows-Sysmon/Operational">*</Select>' }
    'Defender'   = @{ d = 'Microsoft Defender detections and configuration changes'; q = '<Select Path="Microsoft-Windows-Windows Defender/Operational">*[System[(EventID=1006 or EventID=1007 or EventID=1008 or EventID=1009 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5010 or EventID=5012)]]</Select>' }
    # the PCs are seen only through these logs (SIEM without an agent on the PC), so persistence and lateral movement too
    'Tasks'      = @{ d = 'Scheduled tasks created, changed, run; BITS downloads'; q = '<Select Path="Microsoft-Windows-TaskScheduler/Operational">*[System[(EventID=106 or EventID=140 or EventID=141 or EventID=200 or EventID=201)]]</Select><Select Path="Microsoft-Windows-Bits-Client/Operational">*[System[(EventID=3 or EventID=59 or EventID=60)]]</Select>' }
    'RemoteDesktop' = @{ d = 'Remote desktop logons, reconnects and disconnects'; q = '<Select Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational">*[System[(EventID=21 or EventID=22 or EventID=23 or EventID=24 or EventID=25)]]</Select><Select Path="Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational">*[System[(EventID=1149)]]</Select>' }
    'WMI'        = @{ d = 'WMI errors and permanent event subscriptions (persistence)'; q = '<Select Path="Microsoft-Windows-WMI-Activity/Operational">*[System[(EventID=5857 or EventID=5858 or EventID=5859 or EventID=5860 or EventID=5861)]]</Select>' }
    'CodeIntegrity' = @{ d = 'Blocked or audited drivers and programs (code integrity)'; q = '<Select Path="Microsoft-Windows-CodeIntegrity/Operational">*[System[(EventID=3033 or EventID=3063 or EventID=3077)]]</Select>' }
    # own subscription: a PC without the AppLocker logs fails only this one, not the others
    'AppLocker'  = @{ d = 'Programs and scripts blocked or audited by AppLocker'; q = '<Select Path="Microsoft-Windows-AppLocker/EXE and DLL">*[System[(EventID=8003 or EventID=8004)]]</Select><Select Path="Microsoft-Windows-AppLocker/MSI and Script">*[System[(EventID=8006 or EventID=8007)]]</Select>' }
    'Firewall'   = @{ d = 'Windows Firewall rules and settings changed'; q = '<Select Path="Microsoft-Windows-Windows Firewall With Advanced Security/Firewall">*[System[(EventID=2003 or EventID=2004 or EventID=2005 or EventID=2006 or EventID=2033 or EventID=2052 or EventID=2097 or EventID=2099)]]</Select>' }
}
# everything in the Security log, not only the list above (more EPS, more licence)
if ($FullSecurityLog) { $subs['Security'] = @{ d = 'The whole Security log'; q = '<Select Path="Security">*</Select>' } }
$transport = if ($Https) { 'HTTPS' } else { 'HTTP' }
# domain computers, domain controllers, NETWORK SERVICE; outside a domain the DC/DD groups do not
# resolve and Windows refuses the subscription ("the security ID structure is invalid")
$inDomain = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
# certificate logins arrive as the mapped local account provigil-wef (an administrator): BA lets it in,
# without it the login works but WinRM answers "authorization failed, error 5"
$domain = 'O:NSG:BAD:P' + $(if ($inDomain) { '(A;;GA;;;DC)(A;;GA;;;DD)' }) + $(if ($Https) { '(A;;GA;;;BA)' }) + '(A;;GA;;;NS)'
if (-not $inDomain -and -not $Https) { Log 'warning: not in a domain: PCs can only connect with certificates (-Https); this collector still sends its own events' }
$nonDomain = ''
if ($Https) {
    # an empty subject list lets no certificate PC in ("authorization failed, error 5"): any name the CA signed
    $nonDomain = '<AllowedSourceNonDomainComputers><AllowedIssuerCAList>' + (($IssuerCA | ForEach-Object { "<IssuerCA>$_</IssuerCA>" }) -join '') + '</AllowedIssuerCAList><AllowedSubjectList><Subject>*</Subject></AllowedSubjectList></AllowedSourceNonDomainComputers>'
}
$tmp = Join-Path $env:TEMP ('provigil-subs-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    foreach ($name in $subs.Keys) {
        $id = "$Prefix$name"
        $xml = @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>$id</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Description>ProVigil: $($subs[$name].d)</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>Custom</ConfigurationMode>
  <Delivery Mode="Push">
    <Batching><MaxItems>500</MaxItems><MaxLatencyTime>30000</MaxLatencyTime></Batching>
    <PushSettings><Heartbeat Interval="900000"/></PushSettings>
  </Delivery>
  <Query><![CDATA[<QueryList><Query Id="0">$($subs[$name].q)</Query></QueryList>]]></Query>
  <ReadExistingEvents>false</ReadExistingEvents>
  <TransportName>$transport</TransportName>
  <ContentFormat>RenderedText</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
  <PublisherName>Microsoft-Windows-EventCollector</PublisherName>
  $nonDomain
  <AllowedSourceDomainComputers>$domain</AllowedSourceDomainComputers>
</Subscription>
"@
        $f = Join-Path $tmp "$id.xml"
        [IO.File]::WriteAllText($f, $xml)
        # only if it exists: wecutil's "not found" on stderr would stop the script under Stop
        if ((& wecutil es) -contains $id) { & wecutil ds $id | Out-Null }
        & wecutil cs $f
        if ($LASTEXITCODE -ne 0) { Fail "subscription $id not created (wecutil exit $LASTEXITCODE)" }
        Log "subscription $id"
    }
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }

if ($Https) {
    # after the WinRM restarts above; the binding is http.sys's, WinRM made it for the listener.
    # TLS 1.3 (Windows 11, Server 2022+) cannot ask for the PC's certificate mid-connection the way
    # WinRM does by default: ask at the start, or certificate logins end in "access denied"
    $b = (& netsh http show sslcert ipport=0.0.0.0:5986) -join "`n"
    if ($b -notmatch 'Certificate Hash\s+:\s+([0-9a-fA-F]{40})') { Fail 'no HTTPS binding on port 5986' }
    $hash = $Matches[1]
    if ($b -notmatch 'Application ID\s+:\s+(\{[0-9a-fA-F-]+\})') { Fail 'no HTTPS binding on port 5986' }
    $set = @('clientcertnegotiation=enable')
    if ($NoRevocationCheck) { $set += 'verifyclientcertrevocation=disable' }
    & netsh http update sslcert ipport=0.0.0.0:5986 certhash=$hash "appid=$($Matches[1])" @set | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'could not update the HTTPS binding on port 5986' }
    Log "HTTPS 5986: certificate asked at connection start$(if ($NoRevocationCheck) { ', revocation check off (CA without a revocation list)' })"
}

# ---------------------------------------------------------------- 4. log size and firewall
& wevtutil sl ForwardedEvents /ms:$([int64]$ForwardedLogGB * 1GB) /rt:false
# Windows' memory in front of this log is 64 buffers of 64 KB: at 2,000 events/s a disk pause of a
# second or two lost events without a word. 1024 (64 MB, used only when needed); counts from the
# next restart of this server.
$trace = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-ForwardedEvents'
if ((Test-Path $trace) -and (Get-ItemProperty $trace).MaximumBuffers -lt 1024) {
    Set-ItemProperty $trace MaximumBuffers 1024 -Type DWord
    Log 'Forwarded Events log: larger buffers set; restart this server once before connecting many computers'
}
$port = if ($Https) { 5986 } else { 5985 }
Remove-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue
$ports = @("$port")
if ($Syslog) { $ports += @('514', '6514') }
New-NetFirewallRule -DisplayName $Rule -Direction Inbound -Protocol TCP -LocalPort $ports -RemoteAddress $SourceNetworks -Action Allow | Out-Null
if ($Syslog) { New-NetFirewallRule -DisplayName "$Rule (syslog UDP)" -Direction Inbound -Protocol UDP -LocalPort 514 -RemoteAddress $SourceNetworks -Action Allow | Out-Null }
Log "firewall: TCP $($ports -join ',') from $($SourceNetworks -join ',')"

# ---------------------------------------------------------------- 5. the agent, in collector mode
$inst = Join-Path $Kit 'install-provigil.ps1'
if (-not (Test-Path $inst)) { Fail "install-provigil.ps1 not in $Kit (unpack the whole collector kit)" }
& powershell -NoProfile -ExecutionPolicy Bypass -File $inst -Kit $Kit
if ($LASTEXITCODE -gt 1) { Fail "the ProVigil agent was not installed (install-provigil.ps1 exit $LASTEXITCODE, see $env:ProgramData\ProVigil-install.log)" }

$cfgFile = "$Dir\provigil-agent.json"
$cfg = Get-Content -Raw $cfgFile | ConvertFrom-Json
$collector = [ordered]@{ enabled = $true; appliance = $true; forwarded_events = $true; syslog_udp_port = 0; syslog_tcp_port = 0; syslog_tls_port = 0 }
if ($Syslog) { $collector.syslog_udp_port = 514; $collector.syslog_tcp_port = 514 }
$cfg | Add-Member -Force -NotePropertyName collector -NotePropertyValue $collector
# many computers' events: no pacing, a large queue, 20 GB on disk while ProVigil is unreachable
$cfg | Add-Member -Force -NotePropertyName buffer -NotePropertyValue ([ordered]@{ disabled = $true })
$cfg | Add-Member -Force -NotePropertyName buffer_max_events -NotePropertyValue 50000
$cfg | Add-Member -Force -NotePropertyName buffer_spool_max_mb -NotePropertyValue 20480
[IO.File]::WriteAllText($cfgFile, ($cfg | ConvertTo-Json -Depth 5))
Restart-Service ProVigilSvc

$fqdn = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
$target = if ($Https) { "Server=https://${fqdn}:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<CA thumbprint>" } else { "Server=http://${fqdn}:5985/wsman/SubscriptionManager/WEC,Refresh=60" }
Write-Host ''
Write-Host 'ProVigil Windows collector ready.' -ForegroundColor Green
Write-Host "Point the PCs here with configure-source.ps1 (Group Policy startup script or by hand):"
Write-Host "  .\configure-source.ps1 -Collector $fqdn$(if ($Https) { ' -Https -IssuerCA <CA thumbprint>' })"
Write-Host "Group Policy target, if you set it in a GPO yourself:"
Write-Host "  $target"

# The PCs find the collector by name; if its address comes from DHCP and changes, they stop
# forwarding until the name points to the new address.
$dhcp = Get-NetIPConfiguration | Where-Object IPv4DefaultGateway |
    Where-Object { (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).Dhcp -eq 'Enabled' }
if ($dhcp) {
    Write-Host ''
    Write-Host "Warning: this collector's address ($(@($dhcp)[0].IPv4Address.IPAddress)) comes from DHCP." -ForegroundColor Yellow
    Write-Host '  Give it a fixed address (or a DHCP reservation) and a DNS record for its name, then point' -ForegroundColor Yellow
    Write-Host '  the PCs at the name, not the address. Otherwise PCs stop forwarding when the address changes.' -ForegroundColor Yellow
}
