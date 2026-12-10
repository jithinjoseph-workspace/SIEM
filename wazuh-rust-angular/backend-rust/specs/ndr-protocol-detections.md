# NDR protocol detections

Part of gap row 1.1 (tender-oetc-138-gap.md). The sensor ships every protocol log (1.1). Single-event attacks are already caught by the synced SigmaHQ network rules, for example SMB PsExec, admin shares and secretsdump, DCE-RPC PetitPotam and PrintNightmare, Kerberos RC4 tickets and public RDP listeners. This part adds the detections that need counting over a time window, or history.

Code: `ndr-engine/src/detection/multiflow.rs` (`protocol_queries`, `detect_protocol_abuse`). The detections run in the 60-second tier, look at the last 10 minutes, and are suppressed for 1 hour per source, destination and detection. Tags are added to `soar/mod.rs` (incident tags) and to the console alerts page (`pages/analyst/alerts/alerts.ts`).

| Detection | Log | Fires when | Score | Tags |
|---|---|---|---|---|
| Kerberoasting | kerberos | one client asks for RC4 service tickets for 5 or more services | 80 | kerberoasting, t:credential-access |
| Kerberos password guessing | kerberos | 20 or more pre-authentication failures from one client | 75 | kerberos-bruteforce |
| Kerberos user enumeration | kerberos | 15 or more unknown account names from one client | 70 | kerberos-user-enum, t:discovery |
| NTLM password spray | ntlm | failed sign-ins for 10 or more accounts from one client | 75 | ntlm-spray |
| RDP brute force | rdp | 5 or more user names from one client to one host | 70 | rdp-bruteforce |
| RDP from the internet | rdp | an outside address reaches an inside host | 60 | rdp-from-internet, t:initial-access |
| Risky mail attachment | files (source SMTP) | an executable, script, shortcut, disk image or macro file in mail | 70 | risky-mail-attachment, phishing |
| Remote access tool | ssl, dns | an inside host reaches one of 16 remote access tool domains (`RAT_DOMAINS`) | 50 | remote-access-tool, t:command-and-control |
| OT critical command | dnp3, s7comm | a controller is stopped, restarted, initialised, or sent a program download or block delete | 85 | ot-critical-command, ot |
| New OT control command | modbus, dnp3, s7comm | a write or operate command from a host that sent none to that controller in the last 7 days | 75 | ot-new-control-command, ot |

SSH failures: the existing credential stuffing check read Zeek's `auth_success` value as text and never matched. It now reads it as a true/false value.

## Choices

- **Count with SQL, not Sigma.** Sigma rules look at one event at a time. These detections count events per source over a time window.
- **New OT command learns for 3 days first.** The detection stays off for a protocol until the sensor has 3 days of its traffic. Without this, a new sensor would raise an alert for every engineering station.
- **Remote access tools are matched by domain.** These tools run over encrypted connections. The TLS server name and the DNS query are what a sensor can see. Domains are matched exactly or as a parent domain, so `notanydesk.com` does not match.

## Tested

All 10 queries were run against ClickHouse 26.9 on test rows in a scratch database, which was dropped afterwards. Each detection fired on its test case. The negative cases did not fire: a look-alike domain, a write from a known host, and a read command.
