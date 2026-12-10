<#
.SYNOPSIS
  Lab without a Windows domain: certificates so real PCs can send their event logs to the
  collector. Run on your own PC (normal user); nothing runs inside the VM or the PCs from here.

    .\make-lab-certs.ps1 -CollectorIp 192.168.1.100 -Pcs LAPTOP-AMMU,DESKTOP-OFFICE

  Writes C:\ProVigilLab\certs-kit with:
    collector-https\   copy into the collector's ProVigilDeploy folder, run setup-collector.cmd
                       as administrator (HTTPS 5986 + certificate logins; the agent stays as is)
    pc-<NAME>\         copy to that PC, run setup.cmd as administrator (it starts sending its logs)
  Run again with more -Pcs later: the same lab CA is reused, the collector needs nothing new.
#>
param(
    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')][string]$Collector = 'pvwec01',
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.\d+$')][string]$CollectorIp,
    [ValidatePattern('^[A-Za-z0-9_-]{1,15}$')][string[]]$Pcs = @(),
    [string]$Out = 'C:\ProVigilLab\certs-kit'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Web
function NewPass { [System.Web.Security.Membership]::GeneratePassword(24, 0) -replace "'", 'q' }
$store = 'Cert:\CurrentUser\My'
New-Item -ItemType Directory -Force "$Out\ca" | Out-Null

# ------------------------------------------------------------------ lab CA (kept, lab only)
if (Test-Path "$Out\ca\ca.pfx") {
    $ca = Import-PfxCertificate -FilePath "$Out\ca\ca.pfx" -CertStoreLocation $store -Exportable `
        -Password (ConvertTo-SecureString (Get-Content -Raw "$Out\ca\pass.txt").Trim() -AsPlainText -Force)
} else {
    $p = NewPass
    $ca = New-SelfSignedCertificate -CertStoreLocation $store -Subject 'CN=ProVigil Lab CA' -KeyUsage CertSign, CRLSign, DigitalSignature `
        -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3) -TextExtension @('2.5.29.19={critical}{text}ca=1&pathlength=0')
    Export-PfxCertificate -Cert $ca -FilePath "$Out\ca\ca.pfx" -Password (ConvertTo-SecureString $p -AsPlainText -Force) | Out-Null
    Set-Content "$Out\ca\pass.txt" $p
}
Export-Certificate -Cert $ca -FilePath "$Out\ca\ca.cer" | Out-Null
$caThumb = $ca.Thumbprint

function Issue([string]$name, [string]$eku, [string]$dir) {
    $p = NewPass
    $c = New-SelfSignedCertificate -CertStoreLocation $store -Subject "CN=$name" -DnsName $name -Signer $ca `
        -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(2) -TextExtension @("2.5.29.37={text}$eku")
    Export-PfxCertificate -Cert $c -FilePath "$dir\cert.pfx" -Password (ConvertTo-SecureString $p -AsPlainText -Force) | Out-Null
    Remove-Item "$store\$($c.Thumbprint)" -DeleteKey
    Copy-Item "$Out\ca\ca.cer" "$dir\ca.cer"
    # double-click is enough: it asks for administrator itself and keeps the window open at the end
    Set-Content "$dir\run-as-admin.cmd" "@powershell -NoProfile -ExecutionPolicy Bypass -Command `"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \`"%~dp0setup.ps1\`"'`""
    $p
}
$import = @'
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
Import-Certificate -FilePath .\ca.cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$cert = Import-PfxCertificate -FilePath .\cert.pfx -CertStoreLocation Cert:\LocalMachine\My -Password (ConvertTo-SecureString '__PASS__' -AsPlainText -Force)
'@

# ------------------------------------------------------------------ the collector
$dir = "$Out\collector-https"
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
New-Item -ItemType Directory $dir | Out-Null
$p = Issue $Collector '1.3.6.1.5.5.7.3.1' $dir
Set-Content "$dir\setup.ps1" (($import -replace '__PASS__', $p) + @"

# this folder sits inside the collector kit (ProVigilDeploy)
`$kit = Split-Path -Parent `$PSScriptRoot
if (-not (Test-Path "`$kit\install-collector.ps1")) { Write-Host 'copy this folder into the ProVigilDeploy folder of the kit first' -ForegroundColor Red; exit 1 }
& "`$kit\install-collector.ps1" -Kit `$kit -Https -CertThumbprint `$cert.Thumbprint -IssuerCA $caThumb -NoRevocationCheck
"@)
Rename-Item "$dir\run-as-admin.cmd" 'setup-collector.cmd'

# ------------------------------------------------------------------ the PCs
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'configure-source.ps1'
foreach ($pc in $Pcs) {
    $dir = "$Out\pc-$pc"
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $dir | Out-Null
    $p = Issue $pc '1.3.6.1.5.5.7.3.2' $dir
    Copy-Item $source "$dir\configure-source.ps1"
    Set-Content "$dir\setup.ps1" (($import -replace '__PASS__', $p) + @"

# the collector's name -> its address (no DNS in a workgroup lab)
`$hosts = "`$env:SystemRoot\System32\drivers\etc\hosts"
# append only: rewriting hosts fails while antivirus or the DNS client holds it ("Stream was not readable")
# shortcut: an old line for the collector stays first and wins; delete it by hand if its IP changes
if (-not (Select-String -Path `$hosts -Pattern '\s$Collector(\s|$)' -Quiet)) { [IO.File]::AppendAllText(`$hosts, "``r``n$CollectorIp $Collector``r``n") }
& .\configure-source.ps1 -Collector $Collector -Https -IssuerCA $caThumb
"@)
    Rename-Item "$dir\run-as-admin.cmd" 'setup.cmd'
}
Remove-Item "$store\$caThumb" -DeleteKey

Write-Host ''
Write-Host "Ready in $Out" -ForegroundColor Green
Write-Host "1. collector-https -> into the collector's ProVigilDeploy folder; right-click setup-collector.cmd > Run as administrator"
foreach ($pc in $Pcs) { Write-Host "2. pc-$pc -> to $pc; right-click setup.cmd > Run as administrator" }
