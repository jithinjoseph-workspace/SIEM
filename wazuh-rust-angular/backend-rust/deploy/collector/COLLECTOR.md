# ProVigil collectors: collect logs without an agent on every computer

Two collectors, each sending everything to ProVigil over one encrypted connection:

| Collector | Collects | Runs on |
|---|---|---|
| Windows collector | Windows PCs and servers (Windows Event Forwarding, built into Windows) | your Windows Server 2019 / 2022 / 2025 |
| Linux collector | Linux servers, firewalls, switches, anything that sends syslog | the ProVigil Linux collector appliance (OVA / VHDX / QCOW2) |

## Windows collector

1. On a Windows Server (4 vCPU, 8 GB, 100 GB for about 500 PCs), unpack this kit and run as
   administrator: `.\install-collector.ps1`
   (workgroups with machine certificates: `.\install-collector.ps1 -Https -CertThumbprint <server cert> -IssuerCA <CA>`)
   With `-Https` the CA must be in the server's Trusted Root store; the script turns on certificate
   logins and maps the CA's certificates to a local account `provigil-wef` it creates. Each PC needs
   the CA in its Trusted Root store and a machine certificate of that CA (Client Authentication) in
   Local Computer\Personal; configure-source.ps1 lets Windows forwarding read its key.
2. Point the PCs at it with `collector\configure-source.ps1 -Collector <server name>`:
   - domain: Group Policy > Computer Configuration > Policies > Windows Settings > Scripts >
     Startup, PowerShell script `configure-source.ps1` with parameters `-Collector <server name>`
     (put the script on a share readable by Domain Computers);
   - workgroup: run it as administrator on each PC.
3. The collector shows in ProVigil (Collectors page) and every PC under Collected sources
   within a few minutes of its next boot (or `gpupdate /force` and a WinRM restart).

Two collectors for one site: run the install on both and give both names: `-Collector wec01,wec02`.
Each PC then sends to both, and ProVigil keeps one copy of each event.

## Linux collector appliance

1. Import the appliance (OVA for VMware / VirtualBox, VHDX for Hyper-V, QCOW2 for KVM / Proxmox /
   Nutanix, raw for others; 4 vCPU, 8 GB, 200 GB), start it and answer the setup screen: the
   console password, network, the ProVigil address, a deployment token (Agent Deployment), who may
   send syslog, TLS on 6514, and optionally a pair (two appliances sharing one address).
   The screen shows the ProVigil CA fingerprint: compare it with the one on the Collectors page.
   Support: `sudo provigil-support on 4 /path/key.pub` opens SSH with that key for 4 hours.
2. Linux servers: `sudo sh collector/linux-forward.sh --collector <appliance> --ca syslog-tls.crt`
   (with TLS on, copy `/etc/provigil-agent/syslog-tls.crt` from the appliance).
3. Firewalls and network devices: syslog to the appliance, TCP or UDP 514, or TLS 6514.

## What is not collected this way

Log files on Windows servers (IIS, Exchange, SQL) need the ProVigil agent on that server. Cloud
services (Microsoft 365, Entra ID) are connected in the console under Integrations.
