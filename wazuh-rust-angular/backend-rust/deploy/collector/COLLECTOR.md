# ProVigil collectors: collect logs without an agent on every computer

Two collectors, each sending everything to ProVigil over one encrypted connection:

| Collector | Collects | Runs on |
|---|---|---|
| Windows collector | Windows PCs and servers (Windows Event Forwarding, built into Windows) | your Windows Server 2019 / 2022 / 2025 |
| Linux collector | Linux servers, firewalls, switches, anything that sends syslog | the ProVigil Linux collector appliance (OVA / VHDX / QCOW2) |

## Deployment checklist (do this before the first agent or PC)

Everything reaches ProVigil and the collectors by name, so addresses can change without touching
a single computer.

| Step | On-prem (server at the customer) | Cloud (ProVigil hosted, collectors at the customer) |
|---|---|---|
| ProVigil server | fixed IP and a DNS record, e.g. `provigil.company.local` | a public DNS name, e.g. `acme.provigil.example`; TLS passed straight to the gateway (no load balancer ending TLS) |
| ProVigil `.env` | `SITE_DOMAIN=provigil.company.local` | install with `--domain <public name>` (deploy/server/CLOUD.md) |
| Firewall | PCs and collectors to the server: 8443, 8089 | customer site out to the public name: 8443, 8089; nothing in |
| Each collector | fixed IP and a DNS record, e.g. `wec01.company.local` | the same, at the customer |
| PCs | point at the collector's name (Group Policy or the kit) | the same |

Then restart ProVigil and generate install commands and kits in the console (Agent Deployment):
they carry the server's name. Agents also learn every name and address of the server, and keep
working through another one if the first stops answering.

Without a DNS server (a small office in a workgroup): add the names on the router's DNS page, or
pass the collector's fixed address to configure-source.ps1 (`-CollectorAddress 192.168.1.100`),
which writes the hosts line on each PC.

## Before you start: a fixed address and a name

Computers and devices keep sending to the collector's address, so it must not change:

- Give each collector a fixed address, or a reservation on the DHCP server.
- Give it a DNS record and point the PCs at the name, not the address. If the collector ever
  moves, change the DNS record and every PC follows. Without DNS (a workgroup), give
  configure-source.ps1 `-CollectorAddress` (one address per `-Collector` name): it keeps the hosts
  line on each PC; run it again with the new address if the collector moves.
- Firewalls and switches usually take an address: use the fixed one (or the pair's shared one).
- Let only what is needed reach the collector: 5985 / 5986 from the PCs, 514 / 6514 from the
  devices, and from the collector only 8443 out to ProVigil.

A PC that stops checking in shows as **Not connected** on the Collectors page after 30 minutes.

When a collector is away (down, rebuilt, moved), nothing is lost and nothing needs doing on the PCs:

- Each PC keeps its events in its own logs until the collector is back. configure-source.ps1
  raises the Security log to 512 MB (days of events on a normal PC; never lowered).
- Windows' forwarding client can stay stuck after the collector was away. The task
  "ProVigil forwarding check" (installed by configure-source.ps1, runs as SYSTEM every 10 minutes)
  restarts it when the collector answers again, at most once an hour. What it did:
  `C:\ProgramData\ProVigil\forwarding-check.log`; what it would do now:
  `powershell -File C:\ProgramData\ProVigil\forwarding-check.ps1 -DryRun`.
- A rebuilt collector needs the same name (and, in a workgroup, a certificate for that name from
  the same CA); the PCs then reconnect by themselves.
- For production, run two collectors (`-Collector wec01,wec02`): each PC sends to both, so one
  can fail or be rebuilt without a gap.

## Windows collector

1. On a Windows Server (4 vCPU, 8 GB, 100 GB for about 500 PCs), unpack this kit and run as
   administrator: `.\install-collector.ps1`
   (PCs outside a domain, with machine certificates:
   `.\install-collector.ps1 -Https -CertThumbprint <server cert> -IssuerCA <CA>`; add
   `-NoRevocationCheck` when the CA publishes no revocation list, e.g. a home-made CA)
   With `-Https` the CA must be in the server's Trusted Root store. The script then: listens on
   HTTPS 5986, asks for the PC's certificate at the start of the connection (needed with TLS 1.3,
   Windows 11 / Server 2022 and later), turns on certificate logins, maps the CA's certificates to
   a local account `provigil-wef` it creates, and lets that account and any PC name the CA signed
   into the subscriptions. Each PC needs the CA in its Trusted Root store and a machine certificate
   of that CA (Client Authentication) in Local Computer\Personal; configure-source.ps1 lets Windows
   forwarding read its key. The PCs must reach the collector by the name in its certificate (DNS,
   or a hosts file line).
   A collector outside a domain without `-Https` receives no PCs (only its own events): Windows
   forwarding without a domain works only with certificates.
2. Point the PCs at it with `collector\configure-source.ps1 -Collector <server name>`:
   - domain: on a domain controller, as a Domain Admin, run
     `collector\new-collector-gpo.ps1 -Collector <server name> -LinkTo "OU=Workstations,DC=corp,DC=local"`:
     it creates the Group Policy "ProVigil event forwarding" with configure-source.ps1 as a computer
     startup script and links it to the OUs; computers start sending after their next restart
     (by hand instead: Computer Configuration > Policies > Windows Settings > Scripts > Startup,
     `configure-source.ps1 -Collector <server name>` from a share Domain Computers can read);
   - workgroup: run it as administrator on each PC.
3. The collector shows in ProVigil (Collectors page) and every PC under Collected sources
   within a few minutes of its next boot (or `gpupdate /force` and a WinRM restart).

What the collector asks the PCs for: Security (logons, accounts, groups, process starts, tasks,
Kerberos; `-FullSecurityLog` for the whole log), System, PowerShell, Sysmon, Defender, scheduled
tasks and BITS, remote desktop, WMI, code integrity, AppLocker and Windows Firewall changes.
configure-source.ps1 turns on the Task Scheduler log, which Windows ships turned off.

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
