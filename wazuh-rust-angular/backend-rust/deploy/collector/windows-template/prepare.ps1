# Runs inside the template build (collector-windows.pkr.hcl): what install-collector.ps1 can do
# before the server has its name and domain; the rest runs after cloning.
$ErrorActionPreference = 'Stop'
if (-not (Test-Path 'C:\ProVigil\kit\install-collector.ps1')) { throw 'kit_dir is not the unpacked collector kit (install-collector.ps1 missing)' }
Set-Service -Name WinRM -StartupType Automatic
Set-Service -Name Wecsvc -StartupType Automatic
# Forwarded Events: 4 GB, kept when full until the agent has read it
wevtutil sl ForwardedEvents /ms:4294967296 /rt:false
# as in install-collector.ps1: short disk pauses must not lose events
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-ForwardedEvents' MaximumBuffers 1024 -Type DWord
# the build's WinRM listener over HTTP with Basic is Packer's; sysprep removes the build account
Set-Content -Path 'C:\ProVigil\README.txt' -Value @'
ProVigil Windows collector template.
1. Set the Administrator password (asked at first start), rename the server, join the domain.
2. Run as administrator: C:\ProVigil\kit\install-collector.ps1   (workgroups: -Https, see COLLECTOR.md)
3. Point the computers here: C:\ProVigil\kit\collector\configure-source.ps1 or a Group Policy.
'@
