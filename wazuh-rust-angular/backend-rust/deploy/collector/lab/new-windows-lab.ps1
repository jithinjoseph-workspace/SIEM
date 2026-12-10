<#
.SYNOPSIS
  Test lab for the ProVigil Windows collector: two VirtualBox VMs built from a Windows 11 ISO, with
  no clicks. One is the collector and one is a PC that sends it its event logs.

.DESCRIPTION
  Run on the test PC (VirtualBox 7.1 or later installed), as a normal user:

    .\new-windows-lab.ps1 -Iso C:\ISO\Win11_English_x64.iso -Kit C:\Downloads\provigil-kit.zip

  -Kit is the collector kit from the console (Log Collection > Windows collector). Make it with
  the address the VMs reach ProVigil at (this PC's network IP), not localhost.

  What it does (about 40-60 minutes, mostly Windows setup):
    1. a lab CA, a collector certificate and a PC certificate (workgroup = certificate logins);
    2. VMs pvwec01 (collector) and pvsrc01 (PC): Windows 11 Pro, unattended, TPM + Secure Boot,
       bridged to this PC's network;
    3. on pvwec01: certificates, then install-collector.ps1 -Https (WinRM, subscriptions, agent);
    4. on pvsrc01: certificates, configure-source.ps1 -Https, then test events (failed logons,
       a user created, added to Administrators, removed);
    5. waits until the events are in pvwec01's Forwarded Events log.
  Then the PC's events appear in ProVigil under the collector, as a host named pvsrc01.

  Lab only: User Account Control is turned off in the VMs (VirtualBox can then run the scripts as
  administrator), and the VMs use Windows unactivated (fine for testing).

    .\new-windows-lab.ps1 ... -CollectorOnly   # only pvwec01; real PCs join with add-lab-pc.ps1
    .\new-windows-lab.ps1 -Remove     # deletes both VMs and their disks
#>
param(
    [string]$Iso = '',
    [string]$Kit = '',
    [string]$Folder = 'C:\ProVigilLab',
    [ValidateRange(4096, 16384)][int]$MemoryMB = 4096,
    [int]$ImageIndex = 0,
    [string]$BridgeAdapter = '',
    # only the collector: real PCs are added with add-lab-pc.ps1
    [switch]$CollectorOnly,
    # the VMs exist already (an earlier run stopped): new certificates, then the setup steps
    [switch]$Resume,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$Domain = 'provigil.lab'
$Wec = 'pvwec01'
$Src = 'pvsrc01'
$Vms = if ($CollectorOnly) { @($Wec) } else { @($Wec, $Src) }
$User = 'provigil'

function Log([string]$m) { Write-Host "$(Get-Date -Format HH:mm:ss) $m" }
function Fail([string]$m) { Write-Host "new-windows-lab: $m" -ForegroundColor Red; exit 1 }

$vbox = @([Environment]::GetEnvironmentVariable('VBOX_MSI_INSTALL_PATH', 'Machine'), "$env:ProgramFiles\Oracle\VirtualBox") |
    Where-Object { $_ } | ForEach-Object { Join-Path $_ 'VBoxManage.exe' } | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $vbox) { Fail 'VirtualBox not found: install VirtualBox 7.1 or later from virtualbox.org' }
# VBoxManage writes progress to stderr: under Stop, Windows PowerShell would throw on it
function VBox { $ErrorActionPreference = 'Continue'; $out = & $vbox @args 2>&1; if ($LASTEXITCODE -ne 0) { Fail "VBoxManage $($args -join ' '): $out" }; $out }
function Exists([string]$vm) { (& $vbox list vms) -match "^`"$vm`" " }

if ($Remove) {
    foreach ($vm in @($Wec, $Src)) {
        if (Exists $vm) {
            & { $ErrorActionPreference = 'Continue'; & $vbox controlvm $vm poweroff 2>&1 | Out-Null }
            Start-Sleep 3
            VBox unregistervm $vm --delete | Out-Null
            Log "$vm deleted"
        }
    }
    exit 0
}

if (-not $Resume -and -not (Test-Path $Iso)) { Fail '-Iso: the Windows 11 ISO (Microsoft download, multi-edition)' }
if (-not (Test-Path $Kit)) { Fail '-Kit: the collector kit zip (or its unpacked folder) from the console' }
foreach ($vm in $Vms) {
    if ($Resume -and -not (Exists $vm)) { Fail "VM $vm does not exist (run without -Resume)" }
    if (-not $Resume -and (Exists $vm)) { Fail "VM $vm already exists (run with -Remove first, or -Resume)" }
}
New-Item -ItemType Directory -Force -Path $Folder | Out-Null

# ------------------------------------------------------------------ the kit
$kitDir = Join-Path $Folder 'kit'
Remove-Item -Recurse -Force $kitDir -ErrorAction SilentlyContinue
if ((Get-Item $Kit).PSIsContainer) { Copy-Item -Recurse $Kit $kitDir } else { Expand-Archive -Path $Kit -DestinationPath $kitDir }
$deploy = Get-ChildItem -Recurse -Filter deploy.json $kitDir | Select-Object -First 1
if (-not $deploy) { Fail 'deploy.json not in the kit (use the collector kit from the console)' }
$kitDir = $deploy.DirectoryName
$url = (Get-Content -Raw $deploy.FullName | ConvertFrom-Json).manager_url
if ($url -match '//(localhost|127\.|\[::1\])') { Fail "the kit points at $url, which the VMs cannot reach: make the kit with this PC's network IP" }
foreach ($f in @('install-collector.ps1', 'collector\configure-source.ps1', 'install-provigil.ps1')) {
    if (-not (Test-Path (Join-Path $kitDir $f))) { Fail "$f not in the kit" }
}
# run from the repo: the collector scripts next to this one may be newer than the kit's
$repo = Split-Path -Parent $PSScriptRoot
if (Test-Path "$repo\install-collector.ps1") {
    Copy-Item -Force "$repo\install-collector.ps1" "$kitDir\install-collector.ps1"
    Copy-Item -Force "$repo\configure-source.ps1" "$kitDir\collector\configure-source.ps1"
}
Log "kit: ProVigil at $url"

# ------------------------------------------------------------------ Windows edition
if (-not $Resume -and -not $ImageIndex) {
    $detect = & { $ErrorActionPreference = 'Continue'; & $vbox unattended detect "--iso=$Iso" 2>&1 } | Out-String
    $m = [regex]::Matches($detect, '(\d+)\D{0,12}?Windows 1[01] Pro(?! N| Education| for)')
    if ($m.Count -eq 0) { Fail "no Windows 11 Pro edition found in the ISO; pass -ImageIndex (editions: $detect)" }
    $ImageIndex = [int]$m[0].Groups[1].Value
}
Log "Windows edition: image $ImageIndex"

# ------------------------------------------------------------------ certificates
$certDir = Join-Path $Folder 'certs'
New-Item -ItemType Directory -Force -Path $certDir | Out-Null
Add-Type -AssemblyName System.Web
$pfxPlain = [System.Web.Security.Membership]::GeneratePassword(24, 0)
$pfxPass = ConvertTo-SecureString $pfxPlain -AsPlainText -Force
$store = 'Cert:\CurrentUser\My'
$ca = New-SelfSignedCertificate -CertStoreLocation $store -Subject "CN=ProVigil Lab CA" -KeyUsage CertSign, CRLSign, DigitalSignature `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(2) -TextExtension @('2.5.29.19={critical}{text}ca=1&pathlength=0')
$wecCert = New-SelfSignedCertificate -CertStoreLocation $store -Subject "CN=$Wec.$Domain" -DnsName "$Wec.$Domain", $Wec -Signer $ca `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(1) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1')
$srcCert = New-SelfSignedCertificate -CertStoreLocation $store -Subject "CN=$Src.$Domain" -DnsName "$Src.$Domain" -Signer $ca `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(1) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2')
Export-Certificate -Cert $ca -FilePath "$certDir\ca.cer" | Out-Null
Export-PfxCertificate -Cert $wecCert -FilePath "$certDir\$Wec.pfx" -Password $pfxPass | Out-Null
Export-PfxCertificate -Cert $srcCert -FilePath "$certDir\$Src.pfx" -Password $pfxPass | Out-Null
$caThumb = $ca.Thumbprint
$wecThumb = $wecCert.Thumbprint
# kept for add-lab-pc.ps1 (more PCs later); lab only, a real CA's key never sits in a folder
Export-PfxCertificate -Cert $ca -FilePath "$certDir\ca.pfx" -Password $pfxPass | Out-Null
Set-Content -Path "$certDir\ca-pass.txt" -Value $pfxPlain
foreach ($c in @($ca, $wecCert, $srcCert)) { Remove-Item "$store\$($c.Thumbprint)" -DeleteKey }
Log "certificates: lab CA $caThumb"

# ------------------------------------------------------------------ VMs
if (-not $BridgeAdapter) {
    $route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1
    $BridgeAdapter = (Get-NetAdapter -InterfaceIndex $route.ifIndex).InterfaceDescription
}
if (-not ((& $vbox list bridgedifs) -match "^Name:\s+$([regex]::Escape($BridgeAdapter))$")) { Fail "network adapter '$BridgeAdapter' not offered by VirtualBox for bridging; pass -BridgeAdapter (VBoxManage list bridgedifs)" }
Log "network: bridged to $BridgeAdapter"

if ($Resume) {
    if ((Get-Content -Raw (Join-Path $Folder 'lab-login.txt')) -notmatch 'VM login: \S+ / (\S+)') { Fail "no lab-login.txt in $Folder" }
    $vmPass = $Matches[1]
} else {
$vmPass = [System.Web.Security.Membership]::GeneratePassword(16, 0)
Set-Content -Path (Join-Path $Folder 'lab-login.txt') -Value "VM login: $User / $vmPass  (VMs $Wec and $Src)"

# Microsoft's public generic key: picks the edition, does not activate
$genericProKey = 'VK7JG-NPHTM-C97JM-9MPGT-KTCHR'
foreach ($vm in $Vms) {
    Log "creating $vm"
    VBox createvm --name $vm --ostype Windows11_64 --register --basefolder $Folder | Out-Null
    VBox modifyvm $vm --memory $MemoryMB --cpus 2 --firmware efi --tpm-type 2.0 --graphicscontroller vboxsvga --vram 128 `
        --nic1 bridged --bridge-adapter1 $BridgeAdapter --audio-enabled off --clipboard-mode bidirectional | Out-Null
    VBox modifynvram $vm inituefivarstore | Out-Null
    VBox modifynvram $vm enrollmssignatures | Out-Null
    VBox modifynvram $vm enrollorclpk | Out-Null
    VBox modifynvram $vm secureboot --enable | Out-Null
    $disk = Join-Path $Folder "$vm\$vm.vdi"
    VBox createmedium disk --filename $disk --size 65536 --format VDI | Out-Null
    VBox storagectl $vm --name SATA --add sata --controller IntelAhci --portcount 2 | Out-Null
    VBox storageattach $vm --storagectl SATA --port 0 --device 0 --type hdd --medium $disk | Out-Null
    VBox unattended install $vm "--iso=$((Resolve-Path $Iso).Path)" "--user=$User" "--password=$vmPass" "--full-user-name=ProVigil Lab" `
        "--hostname=$vm.$Domain" "--image-index=$ImageIndex" "--key=$genericProKey" --install-additions `
        '--post-install-command=reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f' `
        --start-vm=gui | Out-Null
}
}
Log 'Windows is installing in both VMs (30-50 minutes); this waits'

function GuestRun([string]$vm, [string]$ps) {
    $ErrorActionPreference = 'Continue'
    # Stop in the guest: an error there ends the command with exit 1 instead of passing silently
    $ps = "`$ErrorActionPreference = 'Stop'`n" + $ps
    $out = & $vbox guestcontrol $vm run --username $User --password $vmPass --wait-stdout --wait-stderr `
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -- powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ps))) 2>&1
    @{ ok = ($LASTEXITCODE -eq 0); out = ($out | Out-String) }
}
function WaitReady([string]$vm) {
    $until = (Get-Date).AddMinutes(90)
    while ((Get-Date) -lt $until) {
        # net session works only as administrator: the setup and the UAC change are both done
        $r = GuestRun $vm 'net session *> $null; exit $LASTEXITCODE'
        if ($r.ok) { return }
        Start-Sleep 30
    }
    Fail "$vm not ready after 90 minutes (open it in VirtualBox to see why)"
}
# one zip (kit + this VM's certificate files, never the CA key), copied as a single file and unzipped
# in the guest: VirtualBox versions differ in how they copy folders
function Copy-ToGuest([string]$vm) {
    $stage = Join-Path $Folder "stage-$vm"
    Remove-Item -Recurse -Force $stage, "$stage.zip" -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force "$stage\certs" | Out-Null
    Copy-Item -Recurse $kitDir "$stage\kit"
    Copy-Item "$certDir\ca.cer", "$certDir\$vm.pfx" "$stage\certs"
    Compress-Archive -Path "$stage\*" -DestinationPath "$stage.zip"
    GuestRun $vm "Remove-Item C:\provigil, C:\provigil-in -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory C:\provigil-in | Out-Null" | Out-Null
    VBox guestcontrol $vm copyto --username $User --password $vmPass '--target-directory=C:\provigil-in' "$stage.zip" | Out-Null
    $r = GuestRun $vm "Expand-Archive C:\provigil-in\stage-$vm.zip C:\provigil -Force; Remove-Item C:\provigil-in -Recurse -Force; if (-not (Test-Path C:\provigil\kit\install-collector.ps1)) { exit 1 }"
    if (-not $r.ok) { Fail "$vm`: the kit did not arrive in C:\provigil:`n$($r.out)" }
    Remove-Item -Recurse -Force $stage, "$stage.zip"
}
function Step([string]$vm, [string]$what, [string]$ps) {
    Log "$vm`: $what"
    $r = GuestRun $vm $ps
    if (-not $r.ok) { Fail "$vm`: $what failed:`n$($r.out)" }
    $r.out
}

$certImport = @"
`$p = ConvertTo-SecureString '$pfxPlain' -AsPlainText -Force
Import-Certificate -FilePath C:\provigil\certs\ca.cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-PfxCertificate -FilePath C:\provigil\certs\__VM__.pfx -CertStoreLocation Cert:\LocalMachine\My -Password `$p | Out-Null
Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
"@

# ------------------------------------------------------------------ collector
WaitReady $Wec
Log "$Wec is up"
Copy-ToGuest $Wec
$guestKit = 'C:\provigil\kit'
Step $Wec 'certificates' ($certImport -replace '__VM__', $Wec) | Out-Null
Step $Wec 'install-collector.ps1 -Https' "& '$guestKit\install-collector.ps1' -Kit '$guestKit' -Https -CertThumbprint $wecThumb -IssuerCA $caThumb; exit `$LASTEXITCODE" | Write-Host
$wecIp = ''
foreach ($i in 1..20) {
    $p = (& $vbox guestproperty get $Wec /VirtualBox/GuestInfo/Net/0/V4/IP) -replace '^Value:\s*', ''
    if ($p -match '^\d+\.\d+\.\d+\.\d+$') { $wecIp = $p; break }
    Start-Sleep 5
}
if (-not $wecIp) { Fail "no IP address for $Wec" }
Log "$Wec at $wecIp"

if ($CollectorOnly) {
    Write-Host ''
    Write-Host "Collector $Wec ready at $wecIp. Add real PCs with add-lab-pc.ps1 -Name <computer name>." -ForegroundColor Green
    exit 0
}

# ------------------------------------------------------------------ the PC
WaitReady $Src
Log "$Src is up"
Copy-ToGuest $Src
Step $Src 'certificates and the collector''s name' (($certImport -replace '__VM__', $Src) + "`nAdd-Content C:\Windows\System32\drivers\etc\hosts '$wecIp $Wec.$Domain $Wec'") | Out-Null
Step $Src 'configure-source.ps1 -Https' "& '$guestKit\collector\configure-source.ps1' -Collector $Wec.$Domain -Https -IssuerCA $caThumb; exit `$LASTEXITCODE" | Write-Host
Step $Src 'test events' @'
$ErrorActionPreference = 'Continue'   # net use failing is the point
1..3 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:provigil-nobody NotThePassword1 2>&1 | Out-Null }
$pw = ConvertTo-SecureString ('Tmp!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
New-LocalUser -Name provigil-test -Password $pw | Out-Null
Add-LocalGroupMember -SID S-1-5-32-544 -Member provigil-test
Remove-LocalGroupMember -SID S-1-5-32-544 -Member provigil-test
Remove-LocalUser -Name provigil-test
'@ | Out-Null

# ------------------------------------------------------------------ check
Log "waiting for $Src's events on $Wec (subscriptions refresh every minute, events batch up to 30 s)"
$until = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $until) {
    $r = GuestRun $Wec "(Get-WinEvent -LogName ForwardedEvents -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object MachineName -like '$Src*').Count"
    if ($r.ok -and [int]("0" + $r.out.Trim()) -gt 0) {
        Write-Host ''
        Write-Host "Lab ready: $Src forwards to $Wec ($($r.out.Trim()) events seen)." -ForegroundColor Green
        Write-Host "In ProVigil: Collectors page shows $Wec; search events of host $Src (failed logons 4625, user 4720/4732/4733/4726)."
        Write-Host "VM login is in $Folder\lab-login.txt"
        exit 0
    }
    Start-Sleep 30
}
Write-Host "No events from $Src on $Wec after 10 minutes. On $Wec look at Event Viewer >" -ForegroundColor Yellow
Write-Host "  Applications and Services Logs > Microsoft > Windows > EventCollector, and on $Src at" -ForegroundColor Yellow
Write-Host "  ...> Eventlog-ForwardingPlugin > Operational (certificate or name errors show there)." -ForegroundColor Yellow
exit 2
