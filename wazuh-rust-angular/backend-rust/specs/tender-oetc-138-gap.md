# OETC tender 138/2026 (NDR): ProVigil gap analysis and priorities

Checked against the code on 2026-12-09, every line of the scope (sections 3.2–3.5, NDR & Behaviour
Analytics 1–22, A–H). **Yes** = built; **Partial** = part built, or built another way; **No** =
not built.

## 0. Scope: what they are buying

The tender is an **NDR platform**, not only a sensor. Besides network detection it asks for:
- **built-in UEBA** (item 15, A4–A12, B11, B14, B20): users, AD, privileged accounts;
- **automated response** (16–20): playbooks that act through the customer's EDR, NGFW, NAC, switches;
- **integrations** (D–F): AD, Office 365, Azure, SIEM, threat intel, ticketing.

They do **not** buy a SIEM or an EDR, and **C7 says "completely agentless"**. So every answer must
work from the NDR sensor, logs (syslog, Windows Event Collector / Winlogbeat / NXLog into
`log_intake.rs`), the Microsoft connector and integrations. The ProVigil endpoint agent can be
offered as an optional extra, never as the answer to a line. Lines this changes:
- Endpoint isolation: answer with switch VLAN, ARP isolation from the sensor, cloud deny, NGFW
  block, and (to build) the customer's EDR; not with our agent.
- UEBA: user activity must come from domain controller logs sent agentless (WEC, Winlogbeat,
  NXLog) and Entra ID sign-ins. To check: that UEBA (`ueba.rs`) counts these the same as agent events.
- **NDR licence (2026-12-10).** An NDR-only licence now opens everything above in siem-api: log intake (`log_intake.rs` `takes_logs`), the Microsoft connector, UEBA and AD, threat feeds, asset coverage, syslog devices and reports (`tenancy.rs` `NDR_OR_SIEM`); before, all of it was refused as SIEM and the UEBA job skipped NDR clients. Shared pages accept the NDR permission too (Identity: alerts, Threat Feeds: intel, Asset Coverage: assets) and sit in the NDR menu when the client has no SIEM; Log Sources, Syslog Devices and Retention are back in the tenant-admin menu. The agent card is hidden on the Integrations page for NDR-only clients.

Items 21–22 (managed service, AMC, equipment) and section 3.6 (ISO 27001, cyber team) are company
matters.

## 1. What already answers the tender (agentless)

| Area | Built | Files |
|---|---|---|
| Capture | Zeek, Suricata (AF-PACKET), Arkime full packet capture, TAP / SPAN / packet broker, listen-only NIC | `install-sensor.sh`, `install-customer.sh` |
| Signatures | Suricata rule sets, Sigma (weekly sync) | `detection/updater.rs` |
| Multi-flow detectors (18) | port scan, slow scan, internal recon, credential stuffing, lateral movement, DNS beaconing, data staging, volume anomaly, new external contact, ICMP flood, TLS certificate anomaly, protocol on the wrong port (HTTP/TLS), large exfiltration, off-hours activity, NXDOMAIN flood (DGA), DNS tunneling | `detection/multiflow.rs` |
| Per-host network baselines | daily per host: events, DNS queries, external contacts, external destinations, off-hours count; spikes against a mature baseline | `detection/multiflow.rs` |
| Other detectors | C2 beaconing (also to trusted cloud), lateral movement chains, JA3, JARM (new, per-client switch, not yet proven on live traffic), threat-intel matching, LLM attack-chain matching against MITRE groups | `threat/*.rs` |
| Correlation | Zeek + Suricata by community ID; XDR signals, entities, risk, kill chain, MITRE | `correlator/`, `xdr_engine.rs` |
| Scoring | entity scores (top risky hosts), risk = base × fidelity × rarity × criticality × exposure | `entity_scorer.rs`, `xdr_engine.rs` |
| AI | ARIA investigation, verdicts, similar cases, AI triage, AI suppression, daily briefing, predictions (next kill-chain stage), exposure | `ai/`, `triage/`, `threat/predictor.rs` |
| Hunting | search over all history, IoC check, **retrospective scans** (new rules and IoCs run over past traffic) | `/api/retrospective/*`, `/api/evidence/iocs/check` |
| Evidence | evidence bundles with timeline, annotations, legal hold, integrity check; PCAP per session | `evidence/` |
| Visibility | protocols overview, top talkers, timeline, network map, assets with device type, subnet roles, IPAM subnets, threat map, threat-intel map | `/api/protocols`, `/api/top-ips`, `/api/network-map`, `/api/assets`, `/api/ipam/subnets` |
| Lists | trusted domains (with AI suggestions), trusted cloud, DoH providers, threat-intel watchlist, suppressions | |
| Deception | honeypots (extra, not asked) | `/api/honeypots` |
| Response | firewall block (pfSense, FortiGate, PAN-OS, OPNsense, REST), TCP reset injection, ARP isolation from the sensor, switch quarantine VLAN (UniFi, Cisco, Aruba, SNMP), cloud deny (AWS, Azure NSG, GCP), Entra ID disable user / revoke sessions, AD disable account, Microsoft 365 email quarantine | `soar/`, `response.rs`, `soar_identity.rs` |
| SOAR | playbooks run automatically on every detection; approval and hourly limits; Jira, ServiceNow, e-mail, Teams, Slack, Discord, PagerDuty, webhook, syslog, VirusTotal, Maltiverse, Shuffle, create case, collect evidence | `soar.rs`, `actions.rs`, `decisions.rs` |
| Logs in | syslog, Beats (Winlogbeat), Windows Event Collector, NXLog; Microsoft 365 / Entra / Defender | `syslog.rs`, `log_intake.rs`, `microsoft.rs` |
| Out | syslog (RFC 3164, CEF, JSON, Splunk), REST API, e-mail alerts | `syslog_send.rs` |
| Threat intel | CISA KEV, AbuseIPDB, OTX, Emerging Threats, Feodo, URLhaus, ThreatFox, Spamhaus; own IoCs | `threat_intel/` |
| Storage, HA | ClickHouse on premises, retention, immutable archive; NDR engine leader election and scaling; data lake nodes | `leader.rs`, `nodes.rs`, `retention.rs` |
| Reports | scheduled PDF reports (daily, weekly, monthly), posture history | `tenant_reports.rs`, `posture.rs` |

## 2. Work in priority order

Priority 1 = the tender says **must**, or the scope text repeats it, or the evaluators will demo
it. Priority 4 = nice to have.

### Priority 1: mandatory and demo-critical
| # | Work | Lines it closes | Size |
|---|---|---|---|
| 1.1 | **Ship every Zeek log**: smb_files, smb_mapping, rdp, ssh, kerberos, ntlm, dce_rpc, smtp, ftp, x509, notice, sip, snmp, tunnel; **OT: modbus, dnp3, and s7comm / bacnet / enip with the ICS parsers**; normalise them; protocol pages | must-12 protocol profiling, broad protocols, B7 RDP/SSH misuse, B9 SMB, A23 OT, B17 phishing (SMTP), Kerberos / NTLM attacks | **built 2026-12-09**: `install-sensor.sh`, `install.sh`, `config/vector.toml` ship 30 more logs (S7comm, BACnet, EtherNet/IP / CIP compiled best effort, checked with `zeek -a` before loading); `normalizer/zeek.rs` (transport per log, `summary` of key fields); `/api/events?type=&hours=&limit=` with `detail`; `/api/protocols` → `applications`; Logs page protocol chips, filter, details column. SigmaHQ's Zeek rules (already synced) now have their logs. Sensors get it when the install command is run again |
| 1.2 | **ML layer** on the AI node: isolation forest (unsupervised) per host and per user; k-means / DBSCAN clustering of entities and of anomalies; a supervised classifier trained on analyst verdicts (true / false positive); explanations of each score | **must**-1, **must**-10, **must**-11, 9, 19, 3.4 AI anomaly detection, self-learning | **built 2026-12-09** (spec `ndr-ml.md`): `ndr-engine/src/ml/` hourly per client on the leader: 12 features per internal host from Zeek; isolation forest; k-means peer groups (k by silhouette) and peer outliers; DBSCAN groups hosts flagged in the same way (one incident); reasons in plain words; flagged hosts become detections (`ml_anomaly`); logistic regression trained on case verdicts (`incident_outcomes`, 5-fold cross-validated) predicts how likely each open detection is real. `/api/ml/hosts`, `/api/ml/model`; console page Machine Learning. Per **user** scoring comes with 2.1 (UEBA) |
| 1.3 | **Multi-step playbooks**: ordered steps, AND / OR conditions, a step uses an earlier result (VirusTotal malicious, then contain), branch on failure, templates (ransomware, brute force, phishing, C2, exfiltration), visual step editor | 16, 17, 20 | **built 2026-12-09** (spec `soar-multi-step.md`): action type `multi_step` in `provigil-common` `soar/flow.rs`, shared by NDR and SIEM: AND / OR trigger conditions, ordered steps (up to 20), a step runs on an earlier step's result (succeeded, failed, malicious, clean, skipped), stop on failure, step-level alert conditions; each step logged as its own run; SIEM approval policy applies per step and approvals run the single step; VirusTotal IP reputation for network detections; 5 templates (ransomware, brute force, phishing, C2, exfiltration) at `/api/soar/native/templates`; step editor on the SOAR page. EDR / NAC actions come with 1.4 |
| 1.4 | **Customer EDR, NAC, switch port**: Microsoft Defender for Endpoint (isolate), CrowdStrike Falcon (contain), SentinelOne (disconnect); Cisco ISE (ANC quarantine), FortiNAC, Aruba ClearPass; switch port shutdown (SNMP `ifAdminStatus`, Cisco / Aruba CLI) | 16, D3, D4 | **built 2026-12-09** (spec `soar-containment.md`): `provigil-common` `soar/contain.rs`, actions `edr_isolate` (Defender for Endpoint isolate, CrowdStrike contain, SentinelOne disconnect), `nac_quarantine` (Cisco ISE ANC policy, ClearPass change of authorisation), `switch_port_shutdown` (SNMP: ARP → MAC → bridge port → ifIndex, `ifAdminStatus` down, uplinks refused); single actions and flow steps; SIEM approval policy; integrations on the SOAR page; `snmp` tools in the engine images. FortiNAC not yet (no API access to test against) |
| 1.5 | **Normal-traffic reports**: scheduled report and dashboard of protocols, services, top talkers, bandwidth trend, countries, even with no detections; export | 3.2 and 3.4 (asked twice), A3, reporting | **built 2026-12-09**: `tenant_reports.rs` adds a Network traffic section to the PDF report (download and the daily / weekly / monthly e-mail schedule), from the sensors' Zeek data whether or not anything was detected: connections, volume sent / received, internal hosts, volume trend per hour or day, protocols seen, services, top talkers, outside traffic by country (GeoLite2). Live views stay on the Network page (protocols, top talkers) |
| 1.6 | **Sensor scale**: Zeek cluster with AF_PACKET workers, several capture interfaces per sensor, ERSPAN / GRE / VLAN tested, NIC offloads off in `install-sensor.sh`; remote-branch sensor guide | scalability, C1, TAP / SPAN / NPB, 3.2 branches | **built 2026-12-09** (spec `ndr-sensor-scale.md`): `install-sensor.sh --interface eth0,eth1 --zeek-workers N`: Zeek AF_PACKET worker cluster through zeekctl (N workers per interface, flow-hash fanout), Suricata and Arkime on every interface, NIC offloads off, promiscuous mode and the largest receive ring at every start; Vector reads the cluster logger's logs. Not yet measured on a loaded link: needs a lab run with traffic replay |

### Priority 2: UEBA and Active Directory (item 15 "built-in UEBA")
| # | Work | Lines | Size |
|---|---|---|---|
| 2.1 | **AD connector (LDAP)**: users, groups, OUs, service accounts, privileged and executive accounts, computers; fills entities and peer groups automatically | A12, A17, B20 peer groups, privileged users | **built 2026-12-09** (spec `identity-ad-ueba.md`): `siem-api/src/ad.rs` reads AD over LDAPS every 6 hours (paged, nested privileged groups); users, computers, OUs, groups; privileged, service and executive flags; API `/api/v1/ad/*`; console page Identity |
| 2.2 | **AD security report**: stale admins, never-expiring passwords, Kerberos delegation, AdminSDHolder, SPN accounts (Kerberoastable), weak encryption | A5, A6 | **built 2026-12-09**: 14 checks in `ad.rs` with why and fix; `/api/v1/ad/report`; Identity page, AD security report tab |
| 2.3 | **UEBA from agentless logs**: confirm WEC / Winlogbeat events feed `ueba.rs`; add impossible travel (land speed), leaver activity (disabled account used), admin misuse, privileged session view, users ranked by risk with plain-language reasons | B12, A4, A8, A9, A10, B11, B14, H1 | **built 2026-12-09**: `siem-api/src/ueba_identity.rs`: disabled account logged on, privileged account's first interactive logon on a computer, impossible travel between Microsoft 365 sign-ins; users ranked by risk with reasons (`/api/v1/ueba/users`, Identity page). Not built: privileged session view |
| 2.4 | **More network baselines**: per-host port usage history (new listening or contacted port), long-running sessions, protocol on any non-standard port (not only HTTP/TLS) | 6, 13, B19 | **built 2026-12-09** (spec `ndr-network-baselines.md`): `ndr-engine/src/detection/multiflow.rs`: new contacted port and new listening port against each host's history, outside sessions of 8 hours or more, 16 services on unusual ports |

### Priority 3: assets and integrations
| # | Work | Lines | Size |
|---|---|---|---|
| 3.1 | **Assets**: managed vs unmanaged (has EDR / is in AD / seen only on the wire), asset and user import from CSV, network zones on top of subnet roles | A15, A21, A16 | **built 2026-12-09** (spec `asset-coverage.md`): `siem-api/src/asset_coverage.rs`; `/api/v1/assets/*`; console page Asset Coverage |
| 3.2 | **Passive vulnerability check**: versions from Zeek `software.log`, HTTP user agents, SSH / TLS banners matched to CVEs (today `software.log` sets the OS only) | A22 | **built 2026-12-09** (spec `passive-vulnerabilities.md`): `siem-api/src/passive_vuln.rs`, every 6 hours; `/api/v1/vulnerabilities/passive`; Asset Coverage page. HTTP user agents and TLS banners not used |
| 3.3 | **Threat intel**: STIX / TAXII 2.1 client and server (share our IoCs out), intel import from PDF | D2, F11, F12, F15 | **built 2026-12-09** (spec `intel-exchange.md`): `siem-api/src/taxii.rs`; TAXII server at `/api/taxii2/`; Threat Intel page, Intel exchange |
| 3.4 | **Microsoft**: Azure VNet / NSG flow logs; Office 365 Management Activity API (Exchange mail activity, SharePoint access) | D6, D7 | **built 2026-12-09** (spec `microsoft-connector.md`, part 2): `siem-api/src/ms_activity.rs`; Log Sources page |
| 3.5 | **Other platforms**: pull history from a SIEM's API (Splunk, QRadar, Elastic) to train baselines; Tenable / Qualys / Rapid7 import; ITSM status back to the case | D1, F9, F10 | **built 2026-12-09** (specs `history-import.md`, `scanner-import.md`, `itsm-sync.md`): `history_import.rs`, `scanner_import.rs`, `ticket_sync.rs`; Log Sources and Asset Coverage pages |

### Priority 4: dashboards, reports, catalogue
| # | Work | Lines | Size |
|---|---|---|---|
| 4.1 | Drag-and-drop custom dashboards | H5 | **built 2026-12-09** (spec `custom-dashboards.md`): `siem-api/src/dashboards.rs`; console My Dashboards, widgets over alerts, events, network events, drag and drop, private or shared |
| 4.2 | Reports: entitlements, user activities, activity log; executive dashboard compared with an earlier date | H3, H6 | **built 2026-12-09** (spec `access-reports.md`): `activity_log` (sign-ins from auth-service, changes / refusals / downloads from siem-api), `siem-api/src/activity.rs`, `siem-api/src/executive.rs`; console Executive & Access, CSV downloads |
| 4.3 | Integrations catalogue ("app store") and plugin kit for customer-built connectors | F13, F14 | **built 2026-12-09** (spec `integrations-catalogue.md`): console Integrations (every connector, linked to its set-up page); push sample script; pull connectors described by the client (`siem-api/src/connectors.rs`) |
| 4.4 | "Build your own model" page on top of 1.2 | 3, B22 | **built 2026-12-09** (spec `ndr-ml.md` part 2): `ndr-engine/src/ml/custom.rs`; Machine Learning page: features (built-in or own measures), isolation forest or peer groups, preview, hourly run, detections |

Total: about 30–40 weeks of one developer; priority 1 alone 11–18 weeks.

## 3. Line by line

### 3.2 / 3.4 Objectives and functional requirements
| Requirement | Status | Answer / work |
|---|---|---|
| Central site and remote branches with sensors | Yes | sensors per site; 1.6 for large links |
| Detail from traffic with no threats | Yes | live protocols and top talkers; network section in the scheduled report (1.5) |
| AI anomaly detection, unsupervised ML | Yes | isolation forest and peer groups per host, hourly (1.2) |
| Self-learning | Yes | baselines, fidelity from verdicts, security memory; model retrained hourly from case verdicts (1.2) |
| Visualisation and investigation | Yes | network map, cases, evidence, ARIA, PCAP |
| Automated response | Yes | single-step; 1.3 |
| Broad protocol support | Yes | 40+ Zeek logs incl. OT (1.1) |
| TAP / SPAN / packet broker, in and out, real time | Yes | limits in 1.6 |
| Traffic analysis: DPI, protocol, behaviour, ML | Yes | Zeek protocol parsers and Suricata (1.1), port and session baselines (2.4), ML (1.2) |
| Intrusion detection, known and unknown | Yes | Suricata, Sigma, multi-flow, anomalies |
| Anomaly detection with baseline | Yes | per-host network baselines (DNS, contacts, hours, volume, ports), UEBA |
| Threat hunting | Yes | search, IoC check, retrospective scans |
| Incident response context | Yes | cases, evidence, AI recommendations |
| Integration: SIEM, firewalls, IDS/IPS, endpoint | Yes | SIEM: forward, history pull, TAXII (3.3, 3.5); firewalls: syslog intake and block actions; IDS/IPS: Suricata on the sensor, IDS syslog; endpoint: agent and EDR (1.4) |
| Reporting and visualisation, with normal traffic | Yes | network traffic in the PDF report (1.5); dashboards 4.1 |
| Scalability and performance | Partial | sensor worker cluster and several interfaces (1.6); throughput not yet measured |

### 3.5 Scope of work (services)
Requirements gathering, design, installation, data collection, tuning, integration, alerting,
documentation, demonstration, support, project management: services. Tools that help: the
installers, sensor register / checkin, rule tuning, suppressions, AI triage, PDF reports.

### NDR & Behaviour Analytics 1–22
| # | Status | Answer / work |
|---|---|---|
| 1 must: supervised and unsupervised ML | Yes | isolation forest, k-means, DBSCAN; logistic regression on verdicts (1.2) |
| 2 must: several statistical methods | Yes | baselines, standard deviation, regularity, entropy, rarity |
| 3 custom ML model on premises | Yes | each client's model trained on premises from its own verdicts (1.2); the client's own models (4.4) |
| 4 must: unknown attacks, internal and external | Yes | unsupervised host models (1.2), user models (`ueba_users.rs`), client-built models (4.4), LLM chains |
| 5 profile network entities | Yes | assets, port / session baselines (2.4), host features and peer groups (1.2), user profiles (`ueba_users.rs`) |
| 6 port usage history, protocol on port, relations | Yes | per-host history of contacted and listening ports, 16 services checked against their usual ports, wrong protocol on 80/443, network map relations (2.4) |
| 7 score and prioritise by impact | Yes | risk formula with criticality |
| 8 threat score on a graph | Yes | entity scores, risk fabric, network map |
| 9 ML comparative analysis | Yes | each host against the network and its peer group (1.2) |
| 10 must: clustering of users and entities | Yes | hosts (1.2) and users (`ueba_users.rs`, k-means by silhouette) clustered into peer groups |
| 11 must: grouping of anomalies | Yes | XDR chains per entity; DBSCAN over flagged hosts (1.2) |
| 12 must: protocol profiling, all connections | Yes | every Zeek log, protocols page (1.1) |
| 13 must: profiles beyond IP / port | Yes | DNS, external contacts, hours, volume, port history, session length (2.4) |
| 14, 15, 18 no add-on licence | Yes | licence decision |
| 16 isolation, firewall, switch port, SOAR, NAC | Yes | EDR isolate, NAC quarantine, switch port shutdown, firewall block, VLAN quarantine (1.4) |
| 17 automated playbooks | Yes | multi-step flows with branching and templates (1.3) |
| 19 AI/ML without many manual rules | Yes | ML layer needs no rules or thresholds per feature (1.2) |
| 20 built-in automated response | Yes | |
| 21, 22 managed service, AMC, equipment | — | company |

### A. Technical
| # | Status | Answer / work |
|---|---|---|
| 1 geo intelligence | Yes | GeoLite2 on premises, ASN |
| 2 real-time global view | Yes | threat map |
| 3 traffic services overview | Yes | protocols overview, top talkers; report 1.5 |
| 4 insider threats | Yes | disabled account used, privileged logon on a new computer, impossible travel, users ranked by risk (2.3) |
| 5 AD visibility, best practices | Yes | AD security report, 14 checks with why and fix (2.2) |
| 6 AD weak points | Yes | Kerberoastable, AS-REP roastable, delegation, weak Kerberos, old krbtgt, AdminSDHolder leftovers, stale admins (2.2) |
| 6 threat intelligence | Yes | eight feeds, watchlist |
| 7 risky users and systems dashboard | Yes | hosts (1.2); users on the Identity page (2.3) |
| 8 score with plain-language reason | Yes | hosts (1.2), users (2.3) |
| 9 all employee activity ranked | Yes | Identity → All users: every user ranked by behaviour and alerts, AD users without activity listed |
| 10 privileged user analytics | Yes | privileged accounts from AD; risk weighted; new-computer logons (2.1, 2.3); Identity → Privileged sessions (logon → logoff, type, address, admin rights) |
| 11 malware, C&C, phishing | Yes | C&C, files, intel; risky mail attachments (1.1, ndr-protocol-detections.md) |
| 12 harvest AD context | Yes | LDAP connector: users, computers, groups (nested), OUs, titles, departments (2.1) |
| 13 asset inventory from traffic | Yes | |
| 14 automated node classification | Yes | device type from traffic |
| 15 managed vs unmanaged, OS, hostnames | Yes | Asset Coverage: managed (agent), in AD only, seen only on the network, in inventory but not seen (3.1) |
| 16 network zones | Yes | zones per address or CIDR from the asset inventory, else the subnet role (3.1) |
| 17 critical, privileged, service accounts | Yes | privileged (nested group membership), service (SPN, name), executive (job title) (2.1) |
| 18 subnet detection and naming | Yes | IPAM subnets, subnet roles |
| 19 global allow and block lists | Yes | |
| 20 enriched metadata | Yes | geo, ASN, intel, asset, community ID |
| 21 asset and user import from CSV | Yes | asset inventory CSV (owner, criticality, zone) and users CSV for clients without AD (3.1) |
| 22 passive vulnerability from traffic | Yes | server banners in Zeek software.log (SSH, web, FTP, mail, database) matched to NVD CVEs, KEV flagged (3.2); client software not checked |
| 23 enterprise, cloud, applications, OT/IoT | Yes | Azure flow logs and Microsoft 365 (3.4); Modbus, DNP3, S7comm logs and OT command detections (1.1) |

### B. Threat detection
| # | Status | Answer / work |
|---|---|---|
| 2 lateral movement | Yes | |
| 3 data exfiltration | Yes | volume, staging, large transfer, DNS tunneling |
| 4 privilege escalation | Yes | Kerberoasting, Kerberos and NTLM attacks (1.1), 2.3 |
| 5 command and control | Yes | beaconing, intel, JA3 |
| 6 DGA | Yes | NXDOMAIN flood, entropy |
| 7 RDP, SSH misuse | Yes | RDP brute force and RDP from the internet, SSH failures (1.1) |
| 8 brute force | Yes | credential stuffing; Kerberos, NTLM, RDP, SSH (1.1) |
| 9 SMB and DNS misuse | Yes | DNS; SMB PsExec, admin shares, secretsdump (SigmaHQ Zeek rules on 1.1 logs) |
| 10 unusual connections | Yes | new external contact, recon, scans |
| 11 unusual user activity | Yes | hourly z-score models (2.3); user isolation forest and peer outliers, rule 930007 |
| 12 land speed violation | Yes | Microsoft 365 sign-ins with location (2.3); Windows logons carry no location |
| 13 remote access tools | Yes | signatures, TLS fingerprints; 16 remote access tool domains (1.1) |
| 14 privileged account misuse | Yes | disabled account used, privileged logon on a new computer (2.3); admin-rights sessions; unusual admin-rights use and explicit credentials in the user model |
| 15 TLS fingerprinting | Yes | JA3 against a bad-fingerprint feed, certificate anomaly. JARM server fingerprints are new (2026-12-15): off until a client switches them on, not yet proven on live traffic. No JA4 |
| 16 hosts compromised during the baseline | Yes | intel, signatures, retrospective scans need no baseline |
| 17 spear phishing | Yes | Microsoft 365 / Defender; risky mail attachments (1.1) |
| 19 long-running sessions | Yes | outside connections open 8 hours or more (2.4) |
| 20 peer behaviour | Yes | host (1.2) and user peer groups and outliers |
| 21 syslog correlated with traffic | Yes | |
| 22 custom rules and ML without the vendor | Yes | rules; own ML models (4.4) |
| 23 MITRE ATT&CK | Yes | |
| 24 kill chain per entity in time order | Yes | |

### C. Architecture
| # | Status | Answer / work |
|---|---|---|
| 1 scalable | Partial | engine scaling, data lake nodes; 1.6 |
| 2 on premises only | Yes | including the AI node |
| 3 built-in storage, retention | Yes | |
| 4 out-of-band management, API | Yes | separate management NIC, REST API |
| 5 syslog forwarding | Yes | |
| 6 high availability | Partial | engine leader election, replicated data lake; to prove: master and sensor failover |
| 7 agentless | Yes | see section 0 |

### D. Out-of-box integration
| # | Status | Answer / work |
|---|---|---|
| 1 pull history from SIEM APIs | Yes | Splunk, Elasticsearch / OpenSearch, QRadar, up to 90 days: Windows events analysed for the baselines, other records stored with their own time (3.5) |
| 2 threat intel, STIX / TAXII | Yes | eight feeds; TAXII 2.1 client and server, STIX bundles (3.3) |
| 3 endpoint security isolation | Yes | through the customer's EDR: Defender, CrowdStrike, SentinelOne (1.4) |
| 4 NGFW, NAC | Yes | NGFW; Cisco ISE, ClearPass (1.4); FortiNAC to add |
| 5 syslog in | Yes | |
| 6 Azure flow traffic | Yes | NSG and VNet flow logs from storage into the network detections (3.4) |
| 7 Office 365 email, Azure AD, SharePoint | Yes | Entra and Defender (Graph); Exchange, SharePoint / OneDrive and general audit (Management Activity API) with four checks (3.4) |
| 8 vendor-neutral response | Yes | |

### E, F. SIEM and third-party
| # | Status | Answer / work |
|---|---|---|
| E1 central log management | Yes | |
| E2 syslog to SIEM on detections | Yes | CEF, JSON |
| E3 SIEM data in for enrichment | Yes | syslog, Beats, WEC |
| F8 flexible APIs | Yes | |
| F9 vulnerability management platforms | Yes | Tenable / Nessus, Qualys and Rapid7 exports imported (3.5); no API pull |
| F10 ticketing | Yes | Jira and ServiceNow; ticket status read back onto the case every 10 minutes (3.5) |
| F11 STIX / TAXII | Yes | TAXII 2.1 client (hourly) and server (3.3) |
| F12 intel from PDF, CSV | Yes | PDF, text, HTML and STIX imports, reviewed before adding (3.3) |
| F13 app store | Yes | integrations catalogue (4.3) |
| F14 customer plugins | Yes | webhook, Shuffle; push script, pull connectors (4.3) |
| F15 intel platform forwarding to others | Yes | the watchlist shared as a TAXII 2.1 collection (3.3) |

### G, H. Notification, dashboards, reports
| # | Status | Answer / work |
|---|---|---|
| G12 syslog and e-mail alerts | Yes | |
| H1 real-time user activity | Yes | Identity → Live activity (every 10 s) |
| H2 reports on demand and scheduled | Yes | more report types 1.5, 4.2 |
| H3 entitlements, user activities, activity log | Yes | Executive & Access page (4.2) |
| H4 out-of-the-box reports | Yes | |
| H5 drag-and-drop dashboards | Yes | My Dashboards (4.1) |
| H6 executive dashboard vs the past | Yes | posture history; executive comparison with any earlier date (4.2) |
| H6 live attack map | Yes | |

Count: 111 Yes, 3 Partial, 0 No (114 lines; 100 / 14 / 0 before the user-analytics pass, 93 / 18 / 3 before P4, 83 / 28 / 3 before the 1.1 re-check, 72 / 32 / 10 before P3, 61 / 35 / 18 before P2, 49 / 42 / 23 before 1.2).
