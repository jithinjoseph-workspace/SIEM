# XDR correlation architecture: from alerts to attack stories

Status: architecture, 2026-12-01. Replaces the IP-and-time join in `siem-api/src/corroboration.rs`.
Measured baseline from the dev system (client `acm`: one Windows agent, one NDR sensor, 24 hours).

## 1. The real-world problem

A security team does not need more alerts; it needs to know **which machines are under attack, by
whom, how far the attacker got, and what to do**. Real networks make that hard:

| Real-world condition | What it breaks |
|---|---|
| Thousands of PCs running admin tools, scripts, updaters, developer tools | Behaviour rules fire on normal work: our one PC made 4,181 alerts in 24 hours |
| NAT, DHCP, VPN, Wi-Fi roaming, WSL/Docker/Hyper-V virtual cards | "Same IP" is not "same machine"; one machine has several IPs and one IP has several machines over a day |
| Encrypted traffic (TLS, QUIC) | The sensor sees who talks to whom and when, not what was said |
| Sensors see only some network segments | Many host alerts have no network side at all, and that is normal |
| Agents and sensors buffer when offline; clocks drift | Events arrive late and out of order |
| An MSSP runs hundreds of clients | Every decision must be per client, at scale, with clients fully separated |
| Rules are imperfect, attackers adapt | A rule's quality differs per client and changes over time |

Measured today: 4,181 SIEM alerts and 17 NDR detections in 24 hours; 2 XDR incidents, **both false**
(an info "mid-stream TCP" finding joined to an unrelated host alert by IP and time); **0** of the
real network threats became an incident.

## 2. How it works today

- **SIEM:** agent → gateway → analysis engine (ProVigil and Sigma rules, levels 0–15, MITRE) → alert
  → suppression check → `siem_alerts` → alert queue.
- **NDR:** Zeek + Suricata → Vector → Kafka → NDR engine (joins Zeek and Suricata of one connection by
  Community ID, scores) → `ndr_hits` → NDR alerts.
- **XDR:** every 30 s, a host alert of level 7+ and any `ndr_hit` with the same IP within 10 minutes
  make an incident and a case.

Every rule match is an alert, every alert is shown, and the only link between host and network is
an IP address at a moment in time.

## 3. Principles

1. **Detections are evidence, not alerts.** A rule match is a *signal* with a weight. People see
   *incidents*: a story about an entity (machine, user) backed by signals.
2. **Correlate on facts, not coincidence.** Join on keys that prove two events are one activity
   (the same connection, the same file, the same logon); time and IP alone only add context.
3. **Entities, not addresses.** Everything is resolved to machine, user, process, file, remote party,
   with time-bounded bindings (this IP belonged to this machine from 09:12 to 11:40).
4. **Every weight is learned per client.** Rule quality, what is normal on a machine, how important a
   machine is: measured from that client's data and analysts' verdicts.
5. **Nothing is lost.** Every signal is stored and searchable; noise control decides what a person is
   asked to look at, never what is kept.
6. **Measured, not assumed.** Precision and recall are tested on recorded data before every release.
7. **The storage rule holds.** All platform data in ClickHouse (client database), aggregates computed
   with SQL; agent state read live from the agent database; no files, no in-memory event windows;
   Valkey only for small hot values.

## 4. Architecture

```
 Sources                 Normalise              Resolve            Detect                Correlate                   Act
 ───────                 ─────────              ───────            ──────                ─────────                   ───
 Agent (Windows, Linux)─┐                     ┌─ entities ─┐     ┌ atomic signals ┐    ┌ evidence links (A/B/C) ┐   incidents (stories)
 NDR sensor (Zeek,      ├─► ProVigil Event ──►│  bindings   ├────►│ rules, Sigma,  ├───►│ entity risk (decay)     ├──► timeline + evidence graph
   Suricata)            │   Model (PEM)       │  (IP→host,  │     │ Suricata, NDR  │    │ sequences (ATT&CK chain)│   AI explanation
 Syslog / cloud         ┘                     └  user, …)  ┘     │ engine, UEBA,  │    └────────────┬────────────┘   response (SOAR, tiered)
                                                                  │ intel, vulns   │                 │                       │
                          Enrichment: asset criticality, open CVEs, threat intel, baselines (rarity) │                       │
                                                                                                    ▼                       ▼
                                             Feedback: verdicts → rule fidelity, baselines, suppressions ◄──────────────────┘
```

### 4.1 ProVigil Event Model (PEM)

One schema for every source, so host and network events can be joined. Every event has:
`tenant_id, ts (event time), ingest_ts, source (agent|sensor|syslog), entity keys (host_id, user,
process_guid, src/dst ip+port, community_id, domain, file sha256), action, outcome, raw`.

- The **agent** fills `community_id` for every network connection and DNS query it sees (Sysmon
  event ids 3 and 22, and the Linux agent's network events), with the same algorithm Zeek and
  Suricata use. This one field is what lets a network detection name the process.
- The **sensor** already writes `community_id`; PEM adds `host_id` after resolution (4.2).
- `ts` is the time the thing happened; `ingest_ts` is when we got it. Correlation uses `ts` and
  tolerates late arrival (4.6).

### 4.2 Entity resolution

Tables (client database): `pv_entities` (machine, user, remote party with first/last seen, criticality)
and `pv_bindings` (IP → machine, user → machine, MAC → machine, each with `from`/`to` time and the
source that proved it).

Bindings come from facts, strongest first: the agent's own network cards (inventory, read live from
the agent database and recorded as a binding when they change); DHCP leases seen by Zeek; Kerberos
and NTLM logons (Zeek and Windows 4624/4768) for user ↔ machine; then IP/MAC pairs seen by the sensor.
Virtual and container cards (Docker, WSL, Hyper-V, VPN) are marked and never used to identify a
machine on the network.

Result: "who was 10.0.0.5 at 10:41?" has an answer with a source, even after a DHCP change, and a
laptop that roams between offices stays one machine.

### 4.3 Signals

Every detection from every engine becomes one row in `pv_signals`:
`signal_id, tenant_id, ts, entity (host_id or user), source_engine, rule_id, severity, mitre_tactic,
mitre_technique, risk, evidence keys (community_id, process_guid, file sha256, remote party), raw ref`.

`risk` is computed when the signal is written:

```
risk = base(severity) × fidelity(rule, client) × rarity(behaviour, host) × criticality(entity) × exposure(entity, technique)
```

- **fidelity**: the rule's measured precision for this client (4.7). A rule that is false 95% of the
  time here weighs 0.05; a new rule starts from its global default.
- **rarity**: from the per-host baseline: a (rule, process image, parent, signer) seen every day on
  this host weighs little; first time ever on this host, or in this client, weighs a lot. Extends the
  existing UEBA (`siem-api/src/ueba.rs`) from hourly counts to behaviour combinations.
- **criticality**: a domain controller or a finance server counts more than a test VM (set per client,
  defaults from the machine's role and services seen).
- **exposure**: the host has an open CVE the technique could use (from our vulnerability scanner):
  a network exploit attempt against a machine that is actually vulnerable weighs more.

The analysis engine, the NDR engine, UEBA, Red Swarm (marked as simulation), threat intel and the
vulnerability scanner all write signals. **Signals do not go to the alert queue.**

### 4.4 Evidence links

A link says "these two signals are about the same activity", with a strength and the proof:

| Link | Proof (join key) | Example | Strength |
|---|---|---|---|
| **Connection** | same `community_id` (host network event ↔ sensor record) | `powershell.exe` opened the connection Suricata flagged as C2 | 1.0 |
| **File** | same file `sha256` (sensor file extraction ↔ host file create/execute) | file downloaded over HTTP, then executed on the host | 1.0 |
| **Logon** | same user + machine + time (Kerberos/NTLM on the wire ↔ 4624) | network brute force followed by a successful logon on the host | 0.9 |
| **Name** | same domain/remote IP in a host signal and a network signal | host resolves `x.example`, sensor flags beaconing to it | 0.6 |
| **Proximity** | same entity, close in time, nothing shared | today's rule | 0.1, context only |

Links are found by SQL joins on these keys over the recent window, in ClickHouse, and stored in
`pv_links`. Encrypted traffic still works: the connection key does not need the content.

### 4.5 Entity risk and sequences (when an incident opens)

Two independent triggers, both SQL over `pv_signals` and `pv_links`:

1. **Risk threshold (risk-based alerting).** An entity's risk is the sum of its signals' risk with a
   half-life decay (default 4 hours), counting each (rule, entity) a limited number of times so one
   noisy rule cannot fill it. Crossing the client's threshold opens an incident. Hundreds of weak
   signals spread over normal work stay below; a handful of rare, linked ones cross it.
2. **Attack chains.** Ordered ATT&CK patterns on one entity within a window, using ClickHouse
   `windowFunnel` / `sequenceMatch`, for example: initial access (network) → execution (host) →
   command and control (network); or credential access → lateral movement (logon on another machine).
   A chain opens an incident whatever the risk sum; chains are defined as data, versioned like rules.

A link of strength 1.0 between a medium+ network signal and a host signal is itself a two-step chain.

3. **One decisive signal.** A single signal that is decisive on its own opens an incident without
   waiting for a sum or a chain: a CRITICAL Suricata or intel match with fidelity above the client's
   bar, ransomware or tamper behaviour on a host, a known-bad file hash. This covers network-only
   threats (no agent on the machine, or the host saw nothing) and host-only threats (no sensor on
   that segment).

**Coverage decides link strength.** The connection link needs the sensor to see the same packets as
the host: a SPAN/TAP port inside the network, before any NAT, or the sensor on the host itself. A
sensor outside NAT sees translated addresses, so its Community IDs do not match the host's and the
weaker links (name, logon) are used instead. The Sensors page shows, per segment, which machines
the sensor actually sees (machines with an agent whose connections appear in the sensor's records),
so a missing link is explained by coverage, not mistaken for "no attack".

### 4.6 Incidents (stories)

- **Grouping:** signals of the same attacker (remote party, user, or file) across entities within a
  window merge into **one** incident; a second machine hit by the same attacker joins it as lateral
  spread instead of opening a new one.
- **Content:** timeline of signals, the evidence graph (machine ↔ process ↔ connection ↔ remote party),
  ATT&CK path, affected entities with criticality and exposure, and a plain-language explanation
  written by the local AI node from the evidence only (never invented facts).
- **Late events:** a signal that arrives late (agent was offline) is placed at its event time; an
  incident is re-evaluated when such a signal lands inside its window (bounded look-back, default
  24 hours).
- **Lifecycle and verdicts:** open → investigating → closed with a verdict: *true positive*, *benign
  true positive* (real, but allowed, for example an admin's script), *false positive*. The verdict
  is required to close.

### 4.7 Feedback (the system gets better per client)

- **Rule fidelity:** a ClickHouse aggregate over verdicts: per (rule, client) precision with a
  prior so one verdict does not swing it. Feeds `risk` (4.3) automatically.
- **Benign true positive** → a scoped exception offered with one click (rule + process image +
  host or group), expiring, with a reason and a hit counter. Suppressions stay as the last resort,
  shown on the Suppressions page with how much each hides.
- **Baselines** learn continuously; a host's first 7 days are a learning period with lower weights,
  shown on the host page.
- **Rule health page:** per rule and client: signals per host per day, fidelity, share of incidents.
  Rules that are both loud and wrong are listed for tuning.

### 4.8 Response

Response is tiered by confidence, per client policy: *notify* (any incident); *contain with approval*
(isolate host, block IP; an analyst confirms); *automatic* (only for chains or links of strength 1.0
with a CRITICAL signal and a client that opted in). Every automatic action is reversible and logged.

## 5. Scale and multi-tenancy

- Everything is keyed by `tenant_id`; tables live in the client's database; no query crosses clients.
- Signals are small (one row per detection, not per event); events stay where they are today.
- Correlation runs as scheduled SQL over short windows (every 30 s for links and risk, every minute
  for chains), per client, bounded in parallel like today's workers; heavy clients get their own
  worker under the cluster plan (`provigil-cluster.md`), keyed by client.
- Latency target: network or host signal → incident within 60 seconds.
- Idempotent: every incident and link has a deterministic id from its keys, so a re-run or a late
  event never duplicates.

## 6. Quality engineering (how we know it works)

A **detection lab** that runs on every release:

- **Benign set:** recorded 24-hour captures of normal work (the dev PC and WSL sensor today; later
  pilot clients, anonymised). Target: 0 incidents, signals per host per day reported.
- **Attack set:** Red Swarm campaigns, scripted network attacks (bad user agent, scans, download and
  execute, beaconing, brute force then logon), and public attack datasets replayed through the
  sensor. Target: every scenario becomes exactly one incident, with the right entities and path.
- **Metrics per release:** precision, recall, time to incident, signals per host per day; a release
  that is worse than the previous one is stopped.
- **Per client in production:** fidelity drift and incident volume, on the super-admin health page.

## 7. What is reused, what is replaced

| Today | In this architecture |
|---|---|
| Analysis engine rules, Sigma, Suricata, NDR engine detections | Unchanged as detectors; they write signals |
| `siem_alerts`, `ndr_hits` | Kept for search and audit; signals point to them |
| `corroboration.rs` (IP + time) | Replaced by evidence links and incident triggers |
| UEBA (hourly counts) | Extended to behaviour rarity |
| Suppressions, AI triage | Kept; fed by verdicts; last resort after fidelity |
| Red Swarm | Signal source (marked simulation) and the attack set of the lab |
| Vulnerability scanner | Exposure weight |
| Risk Fabric, Intent Prediction pages | Read entity risk and chains instead of their own estimates |
| XDR queue (`/xdr/alerts`) | Shows incidents first; signals reachable from each incident and by search |

## 8. Build phases (each: spec detail → build → tests → lab run → live test)

| Phase | Content | Exit criterion (measured in the lab) |
|---|---|---|
| **A1 Event model and lab** | PEM fields, `community_id` from the agent for network and DNS events; record the benign and attack sets | Every agent network event carries a Community ID that matches Zeek's for the same connection |
| **A2 Entities and bindings** | `pv_entities`, `pv_bindings` from inventory, DHCP, logons; virtual cards marked | IP → machine correct for the dev PC across WSL/Docker/Wi-Fi; DHCP change followed |
| **A3 Signals and risk** | `pv_signals` from all engines; base, criticality, exposure; fidelity with defaults; rarity from UEBA | Signals per host per day measured; queue still unchanged |
| **A4 Links and incidents** | Evidence links, risk trigger, chain trigger, grouping, late events; new incident page | Benign set 0 incidents; attack set 1 incident per scenario with the process named |
| **A5 Feedback** | Verdicts required, fidelity from verdicts, scoped exceptions, rule health page | Fidelity moves with verdicts; a closed benign case stops recurring |
| **A6 Switch over** | XDR queue shows incidents; old corroboration off; AI explanation; tiered response | Pilot client runs a week with the lab targets met on its own data |

### 8.1 Build status (2026-12-08)

Built in `siem-api/src/xdr_engine.rs` (worker every 30 seconds per client), with the console page
`/xdr/tuning` (`ndr-ui/src/pages/xdr/tuning`). On by default per client; with it on, the old
`corroboration.rs` skips that client.

| Phase | Built | Not yet |
|---|---|---|
| A1 | Community ID on host network events (`db.rs`) | Benign and attack sets not recorded; no lab run |
| A2 | `pv_entities` (role: workstation, server, domain controller from Kerberos events; criticality 1.0 / 1.5 / 2.0, admin override), `pv_bindings` (agent address, inventory network cards without virtual ones, newest wins; users from Windows logons) | DHCP logs as a binding source |
| A3 | `pv_signals` from host alerts (level 3+, CVE findings left out) and network detections; base, fidelity (prior of 2), rarity (earlier days of the last 30 for machine + rule + program), learning ×0.5 for 7 days, criticality, exposure ×1.5 (open High/Critical CVE and an exploit technique); 15-minute pass and an hourly 24-hour pass for late events | UEBA, Red Swarm, threat intel and the scanner as separate signal sources (Red Swarm alerts are not stored) |
| A4 | `pv_links`: connection 1.0, logon 0.9, name 0.6. Triggers: decayed risk (half-life, top N per rule), chains (`windowFunnel`, data in the settings), decisive (tamper and YARA rules, level 15 first seen on the machine, CRITICAL network; fidelity ≥ 0.5), links ≥ 0.9 with a MEDIUM+ network signal. Grouped by remote party else machine for 24 hours; a second machine is noted as lateral spread. Case with a timeline; `GET /api/xdr/incidents/:id` | File (sha256) link; a separate incident page (the case is the incident page) |
| A5 | Verdict required to close a case; `pv_fidelity` hourly from verdicts (a case counts once per rule); a Benign close adds exceptions (rule + machine + program, 90 days); `pv_exceptions` with hits; rule health with "loud and wrong" (> 20 per machine per day, fidelity < 0.3) | |
| A6 | Queue shows open incidents first; AI write-up (every new case); response notify / approve / auto (auto only for chains and connection links with a critical signal, through the AI guardrails) | Pilot week with lab targets |

APIs: `GET|PUT /api/xdr/engine/settings`, `GET /api/xdr/entities`, `PUT /api/xdr/entities/:id`,
`GET|POST /api/xdr/exceptions`, `DELETE /api/xdr/exceptions/:id`, `GET /api/xdr/rule-health`,
`GET /api/xdr/incidents/:id`. Answers to the open questions taken for now: one default
(threshold 100, half-life 4 hours, 3 signals per rule); automatic containment is opt-in per client.

## 9. Decisions (owner delegated design choices)

- Incidents need evidence or a chain; proximity alone never opens one.
- Signals replace alerts as the unit of detection; alerts remain stored and searchable.
- Weights are learned per client from verdicts; nothing is hidden without a visible, expiring reason.
- Correlation stays in ClickHouse SQL (storage rule): no in-memory event windows.

## 10. Open questions for the owner

1. Default risk threshold and half-life per client type (small office vs server farm), or one default
   tuned on the pilot?
2. Automatic containment: offered as opt-in per client, or not in v1?
3. Can pilot clients' benign captures (anonymised) be used in the detection lab?
