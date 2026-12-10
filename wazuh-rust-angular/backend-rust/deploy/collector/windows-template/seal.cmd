@echo off
rem Last build step (collector-windows.pkr.hcl shutdown_command): take away Packer's unencrypted
rem Basic WinRM connection, then generalize. install-collector.ps1 sets WinRM up properly later.
winrm set winrm/config/service @{AllowUnencrypted="false"}
winrm set winrm/config/service/auth @{Basic="false"}
netsh advfirewall firewall delete rule name="Packer WinRM"
C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /quiet /unattend:C:\ProVigil\oobe.xml
