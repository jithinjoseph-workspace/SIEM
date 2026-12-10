# ProVigil collector mode (SIEM without an agent on every computer)

Status: built 2026-12-10. Files: `provigil-agent/src/collector.rs`, `provigil-agent/src/wevt.rs`,
`provigil-gateway/src/core.rs`, `siem-api/src/gateway_api.rs`, `siem-api/src/log_intake.rs`.

## Why

A client that buys SIEM only should not have to install an agent on 500 computers. One
collector per site gathers the logs and sends them on. EDR still needs the agent on each
computer (file integrity, inventory, vulnerabilities, response, tamper protection cannot be done
from a central server).

## Design

```
Windows PCs --Windows Event Forwarding (Group Policy)--> collector VM (Windows Server)
Linux PCs, network devices --syslog UDP/TCP 514-------->   ProVigil agent, collector mode
                                                                 | one HTTPS/gRPC connection
                                                                 v
                                                  gateway --> siem-api log intake --> analysis
```

- The collector is a normal ProVigil agent with `"collector": {"enabled": true}` in its local
  configuration. A group cannot turn it on (it opens listening ports).
- It reads the Forwarded Events log as `forwarded_windows` events and runs syslog listeners
  (UDP and TCP, default 514) giving `forwarded_syslog` events with the sender's address.
  `syslog_allow` limits senders to addresses or IPv4 networks.
- The gateway sends these kinds to siem-api `POST /internal/gateway/forwarded`; they count as
  SIEM data (dropped without the SIEM licence). After a collector's first forwarded batch the
  gateway allows it `GATEWAY_COLLECTOR_MAX_EPS` (default 50,000) instead of the agent's 2,000.
- siem-api puts them through the log intake path the WEC and Beats intake already use: each
  Windows event is filed under the computer named in it, syslog lines keep the sender's address.
  The collector shows as one log source "<name> (collector)" beside its own agent entry.

Reasons: the server path existed and is tested (WEC intake); Windows Event Forwarding is built
into Windows, so nothing is installed on the PCs; one outbound connection per site suits many
sites; the agent's disk spool keeps logs while the link is down.

## Setup per site

1. A Windows Server VM (2 vCPU, 8 GB, 100 GB disk for about 500 PCs). Install the ProVigil agent.
2. Agent local configuration:
   ```json
   "collector": { "enabled": true, "syslog_allow": ["10.1.0.0/16"] },
   "buffer": { "disabled": true },
   "buffer_max_events": 200000,
   "buffer_spool_max_mb": 20480
   ```
3. On the VM: `wecutil qc`, then a source-initiated subscription (Security, System,
   PowerShell/Operational, Sysmon if used) with content format RenderedText.
4. Group Policy for the PCs: Event Forwarding > Configure target Subscription Manager =
   `Server=http://<vm>:5985/wsman/SubscriptionManager/WEC,Refresh=60`; WinRM service automatic;
   add `NETWORK SERVICE` to Event Log Readers; audit policy (logon, account management, process
   creation with command line).
5. Linux: rsyslog `*.* @@<vm>:514` (TCP). Network devices: syslog to the VM.

## Limits

- Linux events are not split per computer in the fleet list (they keep the sender address and
  the hostname inside the line); Windows events are.
- Application log files on PCs are not covered (WEF forwards event logs only); those PCs need the
  agent, or the application sends syslog.
- The Linux agent (other developer) has no collector mode; the collector is Windows.
- Not yet tested with a real WEF subscription; the parsing is tested with the forwarded XML form.
