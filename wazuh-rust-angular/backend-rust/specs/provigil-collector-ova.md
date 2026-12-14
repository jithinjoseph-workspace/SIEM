# ProVigil collectors: a Windows collector and a Linux collector appliance

Status: plan (2026-12-10). Builds on `provigil-collector.md` (collector mode, built 2026-12-10),
`provigil-nodes.md` (master / AI / data lake nodes) and `provigil-cluster.md` (processing workers).

## 0. Revision 2026-12-10: two collectors instead of one appliance

The client approved separate collectors for Windows and for Linux / network devices. This replaces
the single appliance of sections 3-4 for Windows:

| | Windows collector | Linux collector (OVA) |
|---|---|---|
| Collects | Windows PCs and servers (Windows Event Forwarding) | Linux servers, network devices, anything syslog |
| Runs on | Windows Server 2019 / 2022 / 2025, licensed by the customer | our OVA (Ubuntu 24.04 LTS minimal) |
| Receives with | Windows' own Windows Event Collector service (Kerberos in a domain, HTTPS certificates for workgroups: Microsoft's implementation) | `provigil-agent` collector mode: syslog UDP / TCP / TLS |
| Sends with | `provigil-agent` collector mode reading Forwarded Events (built: `wevt.rs`, `collector.rs`) | the same program, Linux build (C0 done) |
| We ship | a setup kit (one command) and a Packer template the customer runs with their own Windows ISO | the OVA (and VHDX / QCOW2 / raw) |

Reasons: Windows Event Forwarding to a Windows collector is Microsoft's own, supported path (both
authentication modes, bookmarks, retries handled by Windows); no own receiver protocol code (old
C2 / C3, about 4 weeks) to build and secure. A Windows Server image cannot be shipped by us
(Microsoft licence: redistribution needs an agreement), so the Windows collector is the customer's
licensed Windows Server set up by our kit. Sections 4 and 6.3 (own WEF receiver, shared bookmarks)
no longer apply; Windows keeps its own bookmarks per subscription on its collector.

Decisions while building (2026-12-10): the OVA's agent runs as root under a systemd sandbox
(its signed self-update replaces its own program); the first-boot screen pins the master's CA by
fingerprint (the gateway sends its certificate followed by the install CA); an unpaced buffer
with a spool now spools instead of dropping (a collector cannot be paced to 1,000 EPS and must
not lose events while the master is away); Windows events reaching the master twice (one
computer, two collectors) are dropped by (client, computer, log, record id), remembered in memory.

Decisions 2026-12-10 (after the path review): collected Windows events go to the rule engine like
an agent's own Windows events (labelled `[<collector id>] (<computer>)`; the engine's output is put
back under the computer's entry), so an event meets the same rules however it arrives; before,
they skipped the ProVigil ruleset and met only Sigma. siem-api answers the gateway only once a
batch is with the engine and stored, so a slow or absent engine or ClickHouse makes the collector
keep the batch on disk (duplicate keys of a failed hand-over are forgotten, so the resend is new).
Syslog events are stored in batches (5,000 or one second per INSERT) instead of one INSERT per line.
Still open: WEC / Beats / connector Windows events sent straight to siem-api (no gateway, ids
that are not agents') still skip the engine.

Phases now (one developer):

| Phase | Work | Weeks | State |
|---|---|---|---|
| C0 | Linux build of `provigil-agent` (static, musl) | 0.5 | done 2026-12-10 |
| C1 | Syslog: TLS 6514, per-sender limits, per-host entries on the server, Linux forwarding script | 1 | done; forwarding script tested in Ubuntu 24.04 |
| W1 | Windows collector kit: `install-collector.ps1` (Windows Event Collector service, default subscriptions as XML, firewall, agent in collector mode, buffer settings), Group Policy kit for the PCs (target, WinRM, Event Log Readers, audit and PowerShell logging), workgroup script | 1.5 | works end to end 2026-12-11: Windows 11 Pro collector (VirtualBox, workgroup, `-Https`) received a real workgroup PC's events and ProVigil stored them as `fwd-<collector>-<pc>`; domain path not yet lab-tested |
| W2 | Packer template for the Windows collector (customer's ISO and licence) | 0.5 | `deploy/collector/windows-template`, Packer-validated; not run |
| C4 | Console: Collectors page, collected sources, silent-source and collector alerts, kits as downloads, EPS meter for the licence | 2 | done: `GET /api/v1/siem/collectors` (collectors.rs), Collectors page, rule 507, p95 EPS meter, kit files |
| C5 | Linux OVA: Packer (OVA, VHDX, QCOW2, raw), hardening, first-boot screen, updates, support mode | 1.5 | `deploy/collector/ova`, Packer-validated, setup and image steps tested in containers. Image 0.1.2 (2026-12-13) started in VirtualBox: setup screen after about 40 s, every question works, Static is the default. Found there: a failed connection left a dead screen (setup waited for the login screen and the login screen for setup) and all answers had to be typed again after a reboot; now the error is shown and the questions open again with the answers. Also a token ending in `=` lost it in an answers file. Both fixed in `provigil-setup`, tested in a container, in the next image. Open: enrolment, receiving syslog and the load test in the VM |
| C6 | Pairs: Linux OVA pair with keepalived; Windows collectors: a second collector in the Group Policy target list | 0.5 | done: keepalived in the setup screen; Windows duplicates removed on the master (`first_delivery`) |
| C7 | Tests: lab, load (3,000 EPS 24 h, bursts), failover, security; sizing from measurements | 2 | syslog TCP load test: 2 M events, 154k EPS, none lost (dev PC); lab, 24 h, failover open |
| | **Total** | **9.5** (about 8 left) | |

## 0b. Decision 2026-12-11: the SIEM is agentless, EDR keeps the agent

Owner decision: for the SIEM, nothing is installed on the PCs. Every PC forwards its events
(Windows Event Forwarding, or syslog for Linux and network devices) to a central collector VM
(Windows or Linux), and the ProVigil agent runs only on that collector. The SIEM's job is collect,
parse, correlate and alert, with **no response actions**. Response (block, kill, isolate) and
everything that needs code on the PC belongs to EDR, which keeps its agent on each PC. Reason: no
per-PC agent overhead for SIEM-only customers. Other vendors offer the same agentless route
(Microsoft Sentinel forwarded events, Splunk on a WEF collector, QRadar MSRPC).

Without an agent on the PC, a SIEM-only PC has no file integrity monitoring, compliance checks,
software inventory, vulnerability scan, active response or text log files (IIS, DHCP), and only
events written after it was connected. These come with the EDR agent.

Changes this needs (order of work):

| # | Change | State |
|---|---|---|
| W1 | Rebuild siem-api so the console kit carries the fixed scripts (`deploy_kit.rs` embeds them) | done 2026-12-11 (release build checked for the `-Https` fixes) |
| S4 | Forwarded Security events meet the same rules as an agent's | checked 2026-12-11: a workgroup PC's 4625 raised rule 60122, its 4688 / 4624 / 4672 / 4738 and Sysmon events raised their rules |
| P1 | Ready-made Group Policy in the kit (target, WinRM, firewall, Event Log Readers, **audit policy** incl. 4688 with command line), customer imports it | built 2026-12-11, not yet run on a domain: `new-collector-gpo.ps1` (in the kit) creates or updates the policy "ProVigil event forwarding" on a domain controller: configure-source.ps1 copied into the policy as a computer startup script (`scripts.ini`, PowerShell with Bypass, so no execution-policy setting is needed), the Scripts extension registered and the version raised, links to the given OUs. Chosen over a GPO backup to import: a backup carries its domain's paths and needs editing per customer. Test with W5 |
| W2b | Wider subscriptions: Task Scheduler and BITS, remote desktop logons, WMI activity, code integrity, AppLocker (own subscription: a PC without its logs fails only that one), Windows Firewall; `-FullSecurityLog`; configure-source turns on the Task Scheduler log | done 2026-12-11: every query checked against a Windows 11 PC's logs (`Get-WinEvent -FilterXml`); not yet re-run on the lab collector |
| S1 | Agent deployment page: SIEM-only licence shows collector kits and the Group Policy, no agent | done 2026-12-11: without EDR the page offers collectors and collector tokens (default 2), no agent enrolment or agent-only kit options; collected computers left out of its agent list |
| S2 | Forwarded PCs listed as assets (name, collector, last seen, "collected, no agent") | done 2026-12-11: Endpoints list marks them "Collected", shows "via collector <id>" instead of a version, no restart / FIM buttons |
| S3 | Agent-only features shown as "needs EDR agent" for collected PCs | done 2026-12-11: their detail view has no agent tabs and says what needs the EDR agent |
| W3 | Per-PC subscription state (`wecutil gr`): expected / sending / never connected on the Collectors page | done 2026-12-11: the collector agent reads `wecutil gr` for every `ProVigil-` subscription each 5 minutes (`wef_status.rs`) and sends one `wef_status` event; siem-api keeps the last per collector in memory (`collectors.rs`, refilled within 5 minutes after a restart) and the page shows each computer's forwarding state, a Failing count, and computers that reach the collector but sent nothing yet (access denied, for example). "Expected" (every PC of the domain) is not known to the collector and is left out. Parser tested against Microsoft's documented layout; not yet against the lab collector's real output |
| S5 | A PC with the EDR agent and a collector must not send its event logs twice: the EDR agent leaves Windows event logs to the collector when the site has one | done 2026-12-11: with SIEM and EDR the gateway sends `modules.pc_logs: false`; an agent not in collector mode then keeps only EDR's channels (Security, Sysmon) and drops log files and commands, a collector keeps all (`apply_modules`, test `pc_logs_off_...`). Chosen per client rather than "when the site has a collector": the gateway does not know a site's collectors, and the decision is that the SIEM never takes logs from PC agents. Agents older than this build ignore the flag until upgraded |
| L2 | Firewall decoders against vendor samples | done 2026-12-11 with the ruleset suite's device samples (community logs, not our own devices): test `provigil-analysisd/tests/firewall_samples.rs`, 357 samples of 18 device types (Check Point, Cisco ASA / FTD / IOS / PIX, F5, FortiGate / FortiAuthenticator / FortiDDoS, Huawei USG, iptables, Junos, NetScreen, Palo Alto, pfSense, SonicWall, Sophos) all read by the expected decoder and raising the expected rule and level. Thin: Check Point (13 of 18 samples are cut short in the suite, 5 tested), pfSense (2), Junos (3); none from a customer's device yet |
| L1 | Boot the OVA | started 2026-12-11: the OVA imports into VirtualBox 7.2 (4 vCPU, 8 GB, bridged) and boots to the setup screen in about a minute; welcome and password dialogs work. Found: boot status lines printed over the setup dialog, and snapd / apport running; fixed in `provision.sh` (ShowStatus=no, `quiet loglevel=3`, snapd and apport purged), needs an image rebuild. Open: finishing the setup with a token (enrolment, syslog in), the rebuilt image |
| L3 | auditd / auth logs in `linux-forward.sh` | done 2026-12-11: auth logs were already forwarded (all of rsyslog); audit events now through auditd's syslog plugin (installs `audispd-plugins` when missing, `--uninstall` turns it off again) instead of reading `audit.log`, which an unprivileged rsyslog (Ubuntu's `syslog` user) cannot read, so audit events were lost; file reading kept as fallback. Tested in an Ubuntu 24.04 container (install, plugin on, uninstall) |
| W5, P2, P3 | Domain lab test; workgroup push of forwarding setup only (`provigil-deploy.exe`); Intune profile | open |
| R1 | Collector away: no hands-on work on PCs | built 2026-12-11, see below |

(Two Windows collectors per site and duplicate removal are already done, phase C6.)

**R1, found 2026-12-11.** The lab collector got a new DHCP address overnight; the PC's hosts line
still named the old one. After the collector had its old address back (now fixed), the PC connected
every minute but sent nothing (collector's HTTPERR: `Timer_ConnectionIdle`, no TLS errors, no failed
logons): Windows' forwarding client stays stuck after its collector was away. Decisions:

- Each PC gets a check (task "ProVigil forwarding check", SYSTEM, every 10 minutes and at startup,
  installed by `configure-source.ps1`, so Group Policy and the kit deliver it). It restarts WinRM
  when the collector answers again after being unreachable, or when the newest forwarding event is
  an error under 30 minutes old while the collector answers; at most once an hour. Why a restart:
  it is what resets the client; restarting while the collector is away gains nothing. Its folder
  (`C:\ProgramData\ProVigil`) is SYSTEM and administrators only, as the task runs as SYSTEM.
  Tested: 8 decision cases (`-SelfTest`) and a dry run on the lab collector (came back → restart,
  up → nothing, away → nothing); not yet seen unsticking a real PC.
- PCs hold events while the collector is away: Security 512 MB, PowerShell 128 MB, Sysmon 256 MB,
  raised only.
- Collectors page: a Windows computer the collector lists as not Active, with nothing for 30
  minutes, is **Not connected** (the 24 hour "silent" waits for quiet devices).
- `install-collector.ps1` warns when the collector's address comes from DHCP; the appliance setup
  defaults to a fixed address; `COLLECTOR.md` says fixed address, DNS name, two collectors.

Resolved the same day, in order: (1) the PC had no hosts line and found the collector through the
router's DHCP names, lost once the collector had a fixed address (Forwarding/Operational 105,
"verify the computer name"); a hosts line fixed it. (2) The PC had dropped its subscriptions after
about 12 hours without the collector (103 "unsubscribed") and, signed in again (104), took none up
until the collector's Windows Event Collector service restarted; then Active at once. (3) The
collector's agent sent to the ProVigil server's old DHCP address (refused all day, events kept in
its offline buffer); pointed at the new one, the backlog arrived (504 → 28,392 events). Lessons:
the ProVigil server needs a fixed address or a DNS name as much as the collector; the forwarding
check does not cover (2), which needs the collector side.

**First client-style test of the Linux appliance (image 0.1.2, VirtualBox, 2026-12-13).** Setup,
enrolment, firewall, SSH and sudo logs, and failed-login alerts worked. Found, with the cause and
the fix for images 0.1.3 and 0.1.4:

| Seen | Cause | Fix |
|---|---|---|
| Boot took 33 s one time and over 5 minutes another, waiting at "Loading essential drivers" | Ubuntu's `mdadm` makes every boot load the RAID drivers, which run a speed test; it stalls when the hypervisor is busy (inferred from where it waited) | `mdadm` and `btrfs-progs` removed; the build stops if RAID drivers are still loaded at boot |
| After a restart the first screen showed no login | the setup service's `Conflicts=` with the login screen also removed it when setup had nothing to do | no `Conflicts=`; the login screen has its own condition (setup done) |
| "Done" screen stuck for 90 s | setup waited for the login screen and the login screen for setup | fixed before (`--no-block`) |
| The collector did not follow the server to its new DHCP address | the server's names are sent (R2 below), but the appliance could not look up `.local` names and its firewall dropped the answers | multicast DNS lookups on (`resolved`, network card setting, port 5353 answers); it never answers others |
| Setup could only reach the server through DHCP | the server was asked before the static address was set | the network is set first, then the server is asked, three tries |
| Up to 14,000 useless logs a day | the firewall logged dropped broadcasts | broadcasts and multicasts dropped without a log |
| "PAM misconfiguration" alert at each login | Ubuntu 24.04 names `pam_lastlog.so` but no longer ships it | the line is removed |
| Agent card: "0.1.0 (outdated)" on the newest version | the keepalive's bare version was compared with `ProVigil v0.1.0` | `gateway_api.rs` writes both the same way |
| 20 logs received while the server was unreachable were lost when the collector restarted (found testing 0.1.3) | stopping cut off the batch being sent, and logs waiting in memory reached the disk only when memory was full | agent: a batch cut off goes back; when the server does not answer, everything waits on disk (`buffer.rs` `hold_on_disk`) and is taken out only once it answers |
| A wrong token said only that the program failed | the agent's reason was not shown | the setup screen says why the token was refused (0.1.4) |

Tested with 0.1.3 in VirtualBox: 4 starts reached the setup screen in 21 to 27 s; with a dead server
address in its settings it moved to `EVOFOX.local` in about 64 s. With the corrected agent put into
that image: 20 logs received while cut off all arrived once, after a restart and after a sudden power
cut. A power cut can still take logs received since the last try to reach the server (up to about 15 s), and
logs received in the first seconds of an outage, before the first try has failed (about 15 s).

Image 0.1.4 (2026-12-14): 3 starts reached the setup screen in 19 s each; a refused token (stand-in
server answering 401) shows the reason and opens the questions again; on the download page since then.
The published OVA was then imported and enrolled through the setup screens with a real token: UDP, TCP
and TLS logs stored, alerts for failed SSH and console logins (rules 5710, 5503, 2501), and 20 of 20
logs received while cut off arrived once after a power cut.

**Load test of the Linux appliance (2026-12-14, VirtualBox, 2 vCPU, 2 GB, server on the same PC).**
Made-up firewall traffic logs over 4 TCP connections, one minute per step: 500 a second were stored
without delay; 1,000, 2,000 and 3,000 a second all arrived, none lost or doubled, but late: the server
took about 700 a second, with the appliance nearly idle. Cause: `fingerprint.rs` compiled two regular
expressions again for every syslog line (0.87 ms a line; 0.02 ms after the fix). With the
corrected server: 1,000 and 2,000 a second without delay, 3,000 stored 30 s and 4,000 54 s after the
end of a one-minute step, none lost (about 2,000 a second held). Steady 2,000 a second for nearly 5
minutes: 580,269 of 580,269 stored, server 0.7 of a core; the network of the PC dropped for a moment
near the end and one batch of 1,000 was stored twice (its answer was lost, the collector sent it again).
Fixed in `log_intake.rs`: the lines of a collector's last batch are remembered (unit test; a network
drop under load still to be repeated on the running server).

Still to test: the steps again, 30 minutes and more at a steady rate, VHDX on Hyper-V, QCOW2 on KVM.

Open: typing the 77-character token (no paste on a text console); proposed: the collector shows a
short one-time code and the admin accepts it in the console.

**R2, built 2026-12-11: agents follow the server.** Decisions and reasons:

- The gateway sends each agent its own names and addresses in `manager_fallbacks` (a new field:
  siem-agent-linux, not ours to change, would use a `manager_urls` list instead of its own address).
  provigil-agent keeps the last answer on disk, tries them after its installed manager, and when
  the list changes reconnects with the same identity (unsent events kept). So an agent that was
  connected once follows a planned or unplanned address change while any one name or address of
  the server still answers.
- Cloud or NAT (`GATEWAY_PUBLIC_HOSTS` set): only the declared names are sent; the machine's own
  addresses are cloud-private and would point agents at unrelated hosts on the customer's network.
  On-prem without it: every name and address (names first). The agent talks only to a server
  with the pinned CA's certificate, so a wrong host never receives data.
- Install commands and the kit use `SITE_DOMAIN` (the server's DNS name) when set, else the host
  the console is opened at, as before.
- Collector (closes R1 (2)): its agent restarts the Windows Event Collector service when a
  computer has been Inactive with no heartbeat for an hour, at most every 6 hours.
- Not covered: an agent installed with only an address, whose server changes address before the
  agent ever connected; and a server whose every name and address changes at once (no product
  finds that by itself). Seen on the lab collector: the first service start after replacing the
  agent timed out (30 s, a new 19 MB program scanned), the second started.

## 1. Goal

A customer imports one ready-made virtual machine (OVA) at each site, answers a first-boot
screen, and it connects to ProVigil. Windows PCs and servers, Linux servers and network devices
send their logs to it with what they already have built in; nothing is installed on them. The
appliance sends everything to the ProVigil master over one encrypted connection.

Example size: 500+ PCs, servers and firewalls, 3,000 events per second (EPS) on average.

## 2. Scope

### In scope

| Source | How it sends | Built today |
|---|---|---|
| Windows 10/11, Server 2016-2025 | Windows Event Forwarding (built into Windows, one Group Policy) to the appliance over HTTPS (client certificate) or HTTP with Kerberos | No (needs Windows Server collector today) |
| Linux servers | rsyslog / syslog-ng / journald forwarding over TCP, TLS or UDP | Yes (plain), TLS no |
| Linux audit (auditd) | rsyslog file input or the auditd syslog plugin | Yes (as syslog) |
| Firewalls, switches, routers, Wi-Fi, proxies | syslog (plain, CEF, LEEF, key=value, JSON) | Yes |
| Anything else that writes syslog | syslog | Yes |

### Out of scope (stated so nothing is assumed)

- Log files on Windows servers (IIS, Exchange message tracking, SQL error logs, DHCP audit files):
  Windows Event Forwarding sends event logs only. Those servers need the ProVigil agent (or the
  application's own syslog output).
- Cloud and SaaS (Microsoft 365, Entra ID, AWS, Google): pulled centrally by the console's
  integrations, not through the appliance.
- EDR (file integrity, inventory, vulnerabilities, response, tamper protection): needs the agent on
  each computer. The appliance is SIEM only.
- NetFlow / packet capture: the NDR sensor, not the appliance.
- SNMP traps, vendor APIs (Check Point OPSEC, Cisco eStreamer): later, as connectors.
- One appliance serving several clients (MSSP shared collector): one appliance belongs to one client.

## 3. Architecture

```
SITE                                                         PROVIGIL (master / AI / data lake)
Windows ──WEF, HTTPS 5986 (cert) or HTTP 5985 (Kerberos)──┐
Linux ────syslog TLS 6514 / TCP 514 / UDP 514──────────────┼─► Collector OVA ─► gateway 8443/8089
Network ──syslog TLS 6514 / TCP 514 / UDP 514──────────────┘   (Linux)          (mutual TLS,
                                                                                 agent key)
```

Inside the appliance (one program, `provigil-collector`, plus the OS):

| Part | Job | Files |
|---|---|---|
| WEF receiver | Serves subscriptions to Windows computers, receives their event batches, keeps each computer's bookmark | new `provigil-agent/src/wef/` |
| Syslog receiver | UDP, TCP, TLS listeners, framing, allow-list, per-sender limits | `provigil-agent/src/collector.rs` (built), TLS added |
| Buffer | memory queue + disk spool while the master is unreachable | `provigil-agent/src/buffer.rs` (built) |
| Transport | batches to the gateway, compression, back-pressure, failover between masters | `provigil-agent/src/transport.rs` (built) |
| Setup and health | first-boot screen, heartbeats, local disk / queue health, self-update | new `provigil-collector` binary + OS scripts |

Decision (C0, 2026-12-10): the appliance runs the `provigil-agent` program itself, built for
Linux x86_64 as a static (musl) program in a container (`rust:alpine`), with
`"collector": {"enabled": true, "appliance": true}`. The appliance switch keeps every endpoint part
off (file integrity, registry, inventory, configuration assessment, rootcheck, osquery, policies,
responses) whatever a group sets (`config.rs` `appliance_parts`). Reason: one program, nothing
copied, less code than a second binary; the separate Linux agent of the other developer is not
touched. (The earlier idea of a second binary `provigil-collector` is dropped; "provigil-collector"
below means this program in appliance mode.)

Central side (master): the gateway and siem-api already accept collector events
(`provigil-collector.md`). Added: one entry per collected computer, a Collectors page, central
collector settings, silent-source alerts (section 7).

## 4. Windows: WEF receiver (own code) — superseded by section 0 (not built)

Windows computers are told by Group Policy where the subscription manager is; they fetch their
subscriptions from it and push events to it. The appliance is that subscription manager. This is
Microsoft's documented protocol (MS-WSMV, WS-Management / WS-Eventing over SOAP).

### 4.1 Protocol work

1. `Enumerate` on `/wsman/SubscriptionManager/WEC`: the computer asks for its subscriptions; the
   receiver answers with the subscriptions defined centrally (section 4.4), each with its XPath
   query, delivery mode (push), batching (max items, max latency) and heartbeat interval.
2. `Subscribe` / events: the computer posts event batches (`Events` messages) to the subscription's
   address; each event is the Windows event XML with RenderingInfo (message text). The receiver
   acknowledges only after the batch is in the buffer (memory + spool), so a crash never loses an
   acknowledged event.
3. Bookmarks: each batch carries the computer's bookmark; the receiver stores it per computer and
   subscription (local SQLite on the appliance) and returns it on the next `Enumerate`, so a
   computer resumes where it stopped (after an appliance restart, or when it moves to another
   appliance of the same site: section 6).
4. Heartbeats: a computer with nothing to send still sends heartbeats; the receiver records "last
   heard" per computer (silent-source detection, section 7).
5. Encodings: UTF-8 and UTF-16 bodies, SOAP faults returned per the protocol for anything refused.

### 4.2 Authentication (both supported, chosen at first boot)

| Mode | For | What the customer does | Appliance side |
|---|---|---|---|
| **HTTPS + client certificates** (default) | domain and workgroup | Computers get a machine certificate (AD CS auto-enrollment, or the ProVigil deploy script issues one from the site CA); Group Policy target `Server=https://collector.site:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<thumbprint>` | TLS 1.2/1.3, client certificate required and checked against the configured CA, computer name taken from the certificate (not from the event) |
| **Kerberos over HTTP** | domains that prefer no certificates | One service account with SPN `HTTP/collector.site`, a keytab uploaded at first boot | SPNEGO / Kerberos authentication and Kerberos message encryption (the body is encrypted although the port is HTTP), computer name from the Kerberos principal |

Reason for HTTPS as default: no domain join, works for workgroups, standard TLS libraries (rustls);
Kerberos needs GSSAPI (system MIT krb5 library through a binding) and is the larger piece.

### 4.3 Event handling

- Streaming XML parsing (quick-xml), no DTD or entity expansion, size limits per event (64 KB) and
  per batch (10 MB), batch count limits.
- The authenticated computer name is attached to every event; an event whose own `Computer` field
  differs keeps both (forwarding chains are legitimate, the difference is visible).
- Events go into the buffer as `forwarded_windows` (the form the server already reads).

### 4.4 Central subscriptions

Defined in the console (Collectors page), sent to appliances with their settings; no `wecutil` on
anything. Default subscriptions shipped:

| Subscription | Channels | Filter |
|---|---|---|
| Security baseline | Security | logon/logoff, failed logons, account and group changes, privilege use, policy changes, process creation (4688), service install (4697), scheduled tasks (4698-4702), log cleared (1102); high-volume object access events dropped (same list as the agent's Security query) |
| System | System | service installs (7045), unexpected shutdowns, time changes, driver loads |
| PowerShell | PowerShell/Operational, Windows PowerShell | script block logging (4104), module logging |
| Sysmon | Sysmon/Operational | all (only on computers that run Sysmon) |
| Defender | Windows Defender/Operational | detections, tamper, configuration changes |
| Domain controllers | Directory Service, DNS Server, Kerberos events 4768-4771 | separate subscription targeted at DCs |

Plus a **deploy kit** (download in the console): the Group Policy settings (target, WinRM service,
Event Log Readers membership for NETWORK SERVICE, audit policy baseline, PowerShell logging), as an
importable GPO backup and a PowerShell script for workgroups.

## 5. Linux and network devices: syslog receiver

Built: UDP and TCP 514, newline and octet-count framing, allow-list, 64 KB lines, 2,000 TCP senders.

To add:
- **TLS syslog (RFC 5425, port 6514)**, optional client certificates; the recommended transport for
  Linux (rsyslog `omfwd` with TLS) and for firewalls that support it.
- **Per-sender limits**: messages per second per address (token bucket), so one noisy device cannot
  starve others; counters of dropped messages reported to the master.
- **Per-host attribution on the server**: the hostname from the syslog header (RFC 3164 / 5424) is
  the computer's entry (like Windows); the sender address is kept as well (a relay forwarding many
  hosts is shown as such).
- **Linux deploy kit**: one script (also an Ansible role) that writes the rsyslog forwarding file
  (TLS, disk-assisted queue so logs wait while the appliance is down), turns on journald forwarding,
  and installs an auditd rule set (exec, identity files, sudoers, SSH keys, kernel modules).
- **Network device guides** in the console for the common brands (FortiGate, Palo Alto, Cisco ASA /
  FTD, Sophos, Check Point, MikroTik, Ubiquiti): which syslog format to choose and the port.

Parsing stays on the master (`siem-parser-gen`, built): known formats by the rules engine, unknown
formats by AI-written parsers after enough samples, raw text always stored.

## 6. Scalability

### 6.1 One appliance

- Design target: **10,000 EPS** sustained, 25,000 EPS bursts of a minute, on 4 vCPU / 8 GB / 200 GB.
  Measured in phase 8; the sizing table is corrected by the measurements.
- Path per event: receive (async, tokio) -> parse (streaming) -> buffer (memory queue, spool to disk
  beyond it) -> batches to the gateway (gRPC, zstd compression, up to 5,000 events per batch).
  No per-event disk write while the master is reachable; no per-event allocation of the XML tree.
- Spool: up to the disk size (default 150 GB of the 200 GB), oldest dropped first with an alert;
  at 3,000 EPS x ~1 KB that is about 14 hours raw (about 2 days with zstd on the spool).
- Back-pressure: when the gateway answers "slow down" (429/503), the appliance keeps receiving and
  spools; Windows computers are acknowledged only once spooled; the console shows the backlog.

### 6.2 More than one appliance at a site

| Pattern | When | How |
|---|---|---|
| **Pair with one virtual IP** (active/standby) | high availability, up to one appliance's load | keepalived (VRRP) inside the OVA, enabled at first boot with the partner's address; the standby takes the address within seconds; Windows computers and rsyslog resend what was not acknowledged |
| **N appliances behind a load balancer** (active/active) | more than one appliance's load | the customer's load balancer (TCP) or DNS round robin; all appliances share the server certificate / keytab for the common name; WEF bookmarks are per computer and kept centrally (section 6.3) so a computer can move between appliances |
| **Split by group** | simple growth without a load balancer | different Group Policy targets per OU (servers -> appliance 1, workstations -> 2); different syslog targets per device group |

### 6.3 Shared state

The only state that matters across appliances is the WEF bookmark per computer. Each appliance keeps
it locally and sends it to the master with its heartbeat; an appliance that sees a computer for the
first time asks the master for the last bookmark. Losing a bookmark costs duplicates, never gaps
(the computer resends from its older bookmark); duplicates are removed on the master by
(computer, channel, record id).

### 6.4 Central side

The gateway already gives collectors 50,000 EPS each (`GATEWAY_COLLECTOR_MAX_EPS`). Beyond one
master's capacity, the processing workers of `provigil-cluster.md` take the gateways and rules
engine; storage grows with data lake nodes (`provigil-nodes.md`).

### 6.5 Sizing table (to be confirmed in phase 8)

| Site | Appliances | Each |
|---|---|---|
| up to 3,000 EPS (about 500-1,500 PCs) | 2 (pair, HA) | 4 vCPU, 8 GB, 200 GB |
| up to 10,000 EPS | 2 (pair) | 8 vCPU, 16 GB, 500 GB |
| beyond | N + 1 behind a load balancer | 8 vCPU, 16 GB, 500 GB |

## 7. Security

### 7.1 Appliance to ProVigil

- Mutual TLS to the gateway with the agent key issued at enrollment (existing); the master's CA is
  pinned at first boot (fingerprint shown in the console next to the enrollment key).
- Only outbound 8443 (or 8089) to the master; nothing from ProVigil connects into the site.
- Settings and subscriptions come signed from the master; the appliance never runs commands from the
  master except its own update and restart.

### 7.2 Sources to appliance

- Windows: authenticated (certificate or Kerberos) and encrypted; unknown computers refused.
- Syslog: TLS with optional client certificates recommended; plain UDP/TCP kept for devices that
  cannot do TLS, limited by the allow-list (addresses / networks) and per-sender limits. Plain
  syslog can be spoofed from inside the allowed networks: documented, and the console marks events
  that arrived over plain syslog.
- Inputs are untrusted: size limits, connection limits, streaming parsers without entity expansion,
  fuzz tests for the WEF and syslog parsers (phase 8), no shell or file names built from input.

### 7.3 The appliance itself

- Minimal Ubuntu Server 24.04 LTS (no desktop, no compilers), CIS Level 1 baseline.
- nftables: only 514/udp, 514/tcp, 6514/tcp, 5985/5986/tcp (WEF), VRRP between a pair; everything
  else closed. SSH off by default; a "support mode" switch from the console opens SSH with a key for
  a limited time and logs it.
- No default password: the first-boot screen forces a new console password.
- Secrets (agent key, keytab, TLS keys) root-only files; the spool on its own disk; with a virtual
  TPM present the spool disk is encrypted (LUKS, key sealed to the vTPM).
- Updates: the collector program through the existing signed agent update path (only after the
  owner publishes a release); OS security updates automatically (unattended-upgrades) at a window set
  in the console.
- The appliance's own logs (logins, setting changes, updates, firewall drops) go to ProVigil as
  events of the client.
- Supply chain: the OVA is built reproducibly by a script (Packer), published with SHA-256 and a
  signature, and with a software bill of materials (SBOM).

### 7.4 Detection of collection problems

- Silent source: a computer or device that sent before and has been quiet for longer than its normal
  gap (default 1 hour for computers, 15 minutes for firewalls) raises an alert (log stopped =
  possible tampering or a broken forwarding).
- "Security log cleared" (1102) and "audit policy changed" (4719) are high-severity rules.
- Appliance down, spool above 70 %, dropped messages, clock drift above 2 minutes: alerts.

## 8. Console changes

- **Collectors page** (tenant admin): appliances with state, version, EPS in and out, backlog, spool
  use, sources per appliance; add (shows the enrollment key and CA fingerprint), drain, remove,
  support mode, update window.
- **Collected sources** in the agent list (or a filter of it): every Windows computer, Linux host and
  network device seen through an appliance, its last event, its appliance, silent-source state.
- **Subscriptions editor**: the default subscriptions, own XPath queries, target groups.
- **Deploy kit** downloads: GPO backup, workgroup script, Linux script / Ansible role, device guides.
- Licence: priced by EPS (section 11): the Licence page shows the client's EPS meter (hourly
  averages, 30-day 95th percentile) against `max_eps`, with warnings, never dropping events.

## 9. Testing

Workgroup certificate path, first real test (2026-12-11). Four gaps showed only when a real PC
outside a domain connected; all are now in `install-collector.ps1 -Https`:

| Symptom (PC: Forwarding log 105 "access denied"; collector: WinRM 192 "authorization failed, error 5") | Cause | Fix in the script |
|---|---|---|
| The PC's certificate never reached the collector (CAPI2 log empty) | TLS 1.3 forbids WinRM's default of asking for the client certificate mid-connection | `netsh http update sslcert ... clientcertnegotiation=enable` on 5986 |
| Certificate refused when the CA has no revocation list | http.sys checks client certificate revocation by default | `-NoRevocationCheck` sets `verifyclientcertrevocation=disable` (lab / home-made CA only) |
| Certificate accepted, then authorization refused | The subscriptions' SDDL allowed only domain groups and NETWORK SERVICE; certificate logins arrive as the mapped local administrator `provigil-wef` | `(A;;GA;;;BA)` added with `-Https` |
| Still refused | An empty `AllowedSubjectList` admits no certificate PC | `<AllowedSubjectList><Subject>*</Subject></AllowedSubjectList>` (the CA list still limits who gets in) |

Also fixed on the way: outside a domain the DC/DD groups do not resolve and Windows refuses the
subscription ("the security ID structure is invalid"); deleting a subscription that does not exist
stopped the script; a local account description over 48 characters; workgroup networks marked
Public (now `Set-WSManQuickConfig -SkipNetworkProfileCheck`). On the PC, rewriting the hosts file
failed while antivirus held it; the lab script now appends.

Lab that worked (2026-12-11): the Windows 11 VM installed by `lab/new-windows-lab.ps1` (its
in-VM automation through VirtualBox guest tools proved fragile: a click pauses the setup window,
VirtualBox 7.2 copies folders differently), then by hand: the kit's `install-collector.ps1`, then
`lab/make-lab-certs.ps1 -CollectorIp <ip> -Pcs <names>` writes `collector-https\` (run on the
collector) and `pc-<name>\` (run on each PC, double-click `setup.cmd`). Lab only: a domain makes all
of this one Group Policy with no certificates. If the ProVigil PC's address changes, the collector
agent's `provigil-agent.json` (manager_url, grpc_url) must follow.

Windows collector lab (2026-12-10): `deploy/collector/lab/new-windows-lab.ps1` builds two VirtualBox
VMs from a Windows 11 ISO without clicks (collector and PC, workgroup, lab CA certificates), runs
install-collector.ps1 -Https and configure-source.ps1 -Https, makes test events and waits until they
reach the collector. Reason for VirtualBox: the test PC is Windows 11 Home (no Hyper-V); reason for
the workgroup + certificate path: it needs no domain controller VM and tests the harder path.

| Test | What |
|---|---|
| Unit | WEF message parsing (real captured batches from Windows 10, 11, Server 2019, 2022, 2025), bookmarks, syslog framing, TLS, limits |
| Fuzz | WEF SOAP / XML parser and syslog parser (cargo-fuzz), 24 h each without a crash |
| Lab | Hyper-V lab: a domain controller, 5 Windows clients, 2 servers, 2 Linux, a firewall VM (OPNsense); both authentication modes; a workgroup client |
| Load | a WEF load generator (own) simulating 2,000 computers and a syslog generator: 3,000 EPS for 24 h, 10,000 EPS for 1 h, 25,000 EPS bursts; CPU, memory, latency to the console |
| Failure | master unreachable for 6 h (spool and catch-up, nothing lost), appliance killed (pair failover, no gap), disk full, clock skew |
| Security | port scan of the appliance, TLS configuration check, CIS check, review of the receivers by a second person |
| Upgrade | appliance update from the previous version with a full spool |

## 10. Phases (superseded by section 0)

One developer; weeks are working weeks.

| Phase | Work | Weeks |
|---|---|---|
| C0 | `provigil-collector` binary for Linux (static), runs the built collector mode on Linux | 0.5 |
| C1 | Syslog: TLS 6514, per-sender limits, per-host attribution on the server, Linux deploy kit | 1 |
| C2 | WEF receiver: subscriptions, events, bookmarks, heartbeats, HTTPS + client certificates | 2.5 |
| C3 | WEF Kerberos authentication and message encryption | 1.5 |
| C4 | Central side: collected sources, Collectors page, subscriptions editor, signed settings, silent-source and appliance alerts, Windows deploy kit (GPO) | 2 |
| C5 | The OVA: Packer build (OVA for VMware, VHDX for Hyper-V, QCOW2 for KVM / Proxmox), hardening, first-boot screen, updates, support mode | 1.5 |
| C6 | Pairs and scale-out: keepalived, shared bookmarks, duplicate removal on the master | 1 |
| C7 | Testing (section 9) and sizing table from measurements | 2 |
| | **Total** | **12** |

Order reason: C0-C1 give a Linux appliance for Linux and network devices quickly (usable for
NDR + syslog clients); C2 brings Windows; C3 only if a client needs Kerberos (it can move after C4).

Against the plan (`provigil-v1-plan.md`, v1.0 on 27 Jan 2027): 12 weeks from now end in early
March 2027, after v1.0. Options: ship C0-C2 + C5 (6.5 weeks, HTTPS-only Windows, single appliance)
as part of v1.0 and the rest in v1.1.

## 11. Owner decisions (2026-12-10)

1. **Priced by EPS.** The licence gets a `max_eps` per client (SIEM module). Collected computers are
   not counted per PC. Measured on the master per client: events per second averaged over each
   hour, the licence compared with the 95th percentile of the hourly averages of the last 30 days
   (so bursts and one bad hour do not count). Over the limit: the console and the super admin are
   warned and the overage is reported; **events are never dropped or delayed for the licence**
   (losing security data is worse than an unpaid overage). Built in C4 (licence claim, meter,
   Licence page). Agents' events count in the same meter; per-PC limits stay for EDR.
2. **Windows authentication: HTTPS with machine certificates first, Kerberos later (my choice).**
   Reasons: works in domains and workgroups, needs no service account or SPN, uses standard TLS
   (rustls) instead of a system Kerberos library, and is the smaller, safer piece to get right.
   Domains with AD CS get certificates by auto-enrollment; others by the deploy kit's script from the
   appliance's site CA. Kerberos (C3) moves to after C7 and is built when a client asks for it.
3. **Any hypervisor.** One Packer build produces: OVA (VMware ESXi / Workstation, VirtualBox),
   VHDX (Hyper-V, Azure Stack HCI), QCOW2 (KVM, Proxmox, Nutanix AHV, OpenStack) and a raw image;
   cloud-init is honoured so the first-boot answers can also come from the hypervisor (automated
   installs). Guest tools: open-vm-tools, hyperv daemons, qemu-guest-agent, all in the image.
4. **No NDR in the appliance.** It stays a log collector. The design does not block adding the
   sensor later (separate service, own capture interface), but nothing of it is built or shipped.

Phase order after the decisions: C0, C1, C2, C5 (first usable appliance, about 5.5 weeks),
then C4, C6, C7; C3 when needed.

## R3. The collector's agent stayed off after a boot (2026-12-12)

- **Seen live:** after a power-on the collector VM was at 100 % CPU, the agent did not answer Windows within 45 s, and Windows gave up on it (System log 7009 and 7000). The PCs kept forwarding to the collector, but nothing left it until the agent was started by hand.
- **Why the recovery actions did not help:** Windows applies them to a service that ran and then failed, never to one whose start timed out.
- **Fix (`service.rs`):** the agent registers the task "ProVigil agent boot check" (SYSTEM; 3 min after a boot, then every 5 min for the first hour), which starts the service when it is not running. The agent registers it itself, so every installer and upgrade gets it. The task deletes itself when the service is gone.
- **Only the first hour:** an administrator's later stop stays a stop, and an upgrade that swaps the program is not disturbed. A delayed automatic start was not used: it would leave every PC unprotected for its first minutes.
- **Tested on the lab collector:** agent stopped, task run, agent running again. The trigger itself has not been through a real slow boot yet.
- **R2 confirmed the same day:** the server's address had moved from .104 to .105 and another device answered on .104. The agent refused that device's certificate and reached the server by its name. The lab collector now has the server's name as its first address.

## L4. Windows collector load test (2026-12-12)

- **Tool:** `deploy/collector/lab/wef-load.py` plays up to 100 workgroup PCs with certificates of the lab CA over the real forwarding protocol, so the Windows services, the agent, the gateway and the server are all in the measurement. Sysmon registry events (ID 12, about 1.6 KB of XML, no rule alerts on them). Each event carries its own record id; lost and duplicate events are counted in ClickHouse.
- **Where:** collector VM pvwec01 (Windows 11, 4 GB RAM, VirtualBox in its slow mode next to Docker), server and test tool on the same PC (15 GB RAM, about 1 GB free). A server of its own should do better; 8 GB RAM was not tested.

| Events/s | Agent before, 2 vCPU | Agent after, 2 vCPU | Agent after, 4 vCPU |
|---|---|---|---|
| 250 | 25 s behind (median), 69 s at most | - | - |
| 500 | 128 s behind (median), 239 s at most | 0.3 s | - |
| 1,000 | - | 0.3 s, 1.4 cores | 0.3 s, 2.4 cores |
| 2,000 | - | 18 s, all cores busy | 0.3 s, 2.9 cores |
| 3,000 | - | 63 s, all cores busy | 3.7 s, 3.5 cores |
| 5,000 (60 s) | - | - | 36 s, all cores busy |

Delay is the median from the event's time to its storage. Steps of 60 to 100 s. Cores are the whole VM's, with Windows' own work and the measuring script.

Found and fixed:

- **About 200 events/s at most:** the agent saved its position in the Forwarded Events log after every event, and antivirus scanned that file each time. Now once per batch (`wevt.rs`).
- **Crash lost events:** the position was ahead of what had been delivered; an agent killed at 1,000 events/s lost 576 of 90,000. For the Forwarded Events log the position is now saved only after delivery (`EventBuffer::progress`); killed at 3,000 events/s: 179,300 of 179,300 stored, no duplicates. An agent's own logs keep the old order, because the server does not look for duplicates there.
- **Events under the wrong client:** the agent list forgets a computer whose row is not stored yet, and its next events went to the default client's database (48 test events). `tenancy::tenant_of` now gives a collected computer its collector's client.
- **Collector service left stopped:** an agent that ended between the stop and the start of the R1 service restart left the Windows Event Collector service stopped. The agent now starts it when it is stopped (`wef_status.rs`), seen working on the lab collector.

Known and left: the R1 restart ("at most every 6 hours") is counted from the agent's start, so an agent that restarts often restarts the service as often.

### L4b. The 30-minute run at 2,000 events/s (4 vCPU, 4 GB)

Did not hold: about 1,000 events/s reached the server, and the rest waited in the Forwarded Events log. The short steps above hid this, because the agent's memory queue took the difference. Found and fixed:

- **One batch of 100 events at a time:** with answers at 0.1 s that is 1,000 events/s. Batches are now up to 1,000 events (still 1 MB at most).
- **Memory:** 200,000 queued events took about 750 MB, and Windows Update started during the run: 144 MB left of 4 GB. The collector kits now queue 50,000 in memory; the rest goes to disk. 4 GB is too little for a collector; 8 GB stays the minimum.
- **One file write per event once the queue was full:** events going to disk are now written in groups (`EventBuffer::push_all`).
- **The log ran over unread events:** 33,745 events overwritten in the 4 GB log while the agent was about 1.6 million events behind. A bigger log (`-ForwardedLogGB`) gives more time; the cure is a load the collector can hold.
- **A batch cut off by a timeout lost events:** the server marked them as delivered before handing them to the rule engine, and took the collector's second try for duplicates. The hand-over now runs to its end even when the gateway stops waiting (`gateway_api.rs`, `take_forwarded`).
- **A power cut emptied the saved position:** after a hard power-off the position file held only zeros, and the agent went on with new events only, leaving 236,000 unread. The file is now forced to the disk before it replaces the old one, at most once a second, and a collector without a usable position reads the whole log again.

The rule engine and the storage lost nothing: 5,358,870 events processed, the same number stored.

### L4c. Final 30-minute runs at 2,000 events/s (4 vCPU, 4 GB)

| Run | Stored of 3,600,000 | Delay (median / 95 %) | Cores used |
|---|---|---|---|
| After the L4b fixes | 3,598,489 | 0.4 s / 0.7 s | 2.6 |
| After the two fixes below | 3,600,000, no duplicates | 0.3 s / 0.6 s | 1.4 |

- **1,440 events lost inside Windows:** its trace session `EventLog-ForwardedEvents` had 64 buffers of 64 KB; its "Events Lost" counter showed exactly 1,440. `install-collector.ps1` now sets 1,024 buffers; counts from the next restart of the server.
- **71 events in the log but not delivered:** most likely skipped while reading (not proven). The reader now takes events handed out together with an error, and sees a gap in the log's record numbers and reads it again.

Still open: 24 hours, 8 GB RAM, a Windows Server on its own hardware, two collectors, a domain.

## R4. Slow reconnect after a server restart (2026-12-14)

The test collector came back about 5 minutes after the server. The server gave agents every address of its PC, also those of VirtualBox, Hyper-V and the Windows hotspot, and the agent spent about 2 minutes on each.

- **Server** (`tls.rs` `reachable_hosts`): sends its names and the addresses other computers can reach. Addresses of virtual adapters, of adapters that are off and 169.254.x.x are left out; the address with the route to other networks always stays. Agents already installed gain from this too.
- **Agent** (`transport.rs` `Failover`): before it changes server it checks which ones accept a connection (3 s) and takes the first. While none answers it checks again at every failed request. It still moves through the list when none answers, because an agent behind a proxy cannot check directly. Needs a new agent build.
