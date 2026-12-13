# Console roadmap: one command center, coverage, data engineering

Status: plan (2026-11-11). From the owner's review of an "AI-native predictive SecOps" product's
screens. We take ideas, never their design, wording or names; every page is our own.

The comparison in one line: ProVigil does more (own EDR agent with live-tested response actions,
vulnerabilities, 3,205 SCA checks, 6 compliance frameworks, FIM with who-data, SOAR, gateway for
10,000 agents), but looks more complicated: 45 sidebar entries, each feature on its own page,
no single screen that tells the story.

## 1. Threat Center (new home page) — highest value

One screen built from data we already have, linking into the detailed pages:

| Block | Source we already have |
|---|---|
| Posture strip: yesterday / today / tomorrow | `/api/v1/posture` (built 2026-11-11) |
| Live risk line (last hours) | alerts per minute by severity (ClickHouse `siem_alerts`) |
| Live counters: events/s, detections/min, predictions/min | gateway metrics, engine counters, `siem_threat_predictions` |
| Detections by engine: rules, Sigma, AI triage, intent, deception, Red Swarm | the tables behind each page |
| Data readiness score (section 3) | parsers, agents, event sources |
| Detection ticker (newest high/critical) | `siem_alerts` over the WebSocket bus |
| Attack-chain ticker (intent dossiers moving through the kill chain) | `siem_intent_dossiers` |
| Threat map for the SIEM (alert source IPs) | GeoIP (`geomap.rs`); today's Attack Map is NDR-only |

## 2. Sidebar regrouped

45 entries into about six sections, nothing removed: Command (Threat Center, Posture, Cases),
Detect (Alerts, Triage, Sigma, Rules, MITRE coverage, Predictions, Intent, Deception, Red Swarm),
Investigate (Investigation, Copilot, Telemetry, Threat Intel), Respond (Active Response, SOAR),
Assets (Agents, Vulnerabilities, Compliance, FIM), Configure (Parsers, Logtest, Suppressions, AI
Oversight). Search box over all pages stays.

## 3. Data readiness score

"Is my data good enough to detect attacks?" per tenant, 0–100:
- agents enrolled vs active, and last event age per agent;
- the event sources expected for the fleet (Windows Security, Sysmon, PowerShell, Linux auth,
  syslog devices) present or missing;
- share of events decoded (known decoders + learned parsers) vs unmatched;
- clock skew and duplicate rates.
Each missing item says what to fix (install Sysmon, enable audit policy, add a parser).

## 4. ATT&CK coverage (extends the existing MITRE page, `/analyst/mitre`)

Today the page shows the Enterprise matrix with alerts per technique ("firing"). Add:
- **Detection content**: rules and Sigma rules mapped to each technique (counts, list on click).
- **Runnable**: the rule's data source is present (from section 3), e.g. Sysmon-based rules only
  count where Sysmon events arrive.
- **States**: firing (alerts in the period), runnable but quiet, has rules but no data
  ("blind: no data"), no rules ("blind: no content").
- **Summary**: techniques, % runnable, firing now, events detected, blind spots; filter by tactic.
- **Fix-it links**: a blind technique links to the data source to enable or to Red Swarm to test it.

## 5. Data engineering view ("router" idea, our own name later)

Event filters done 2026-11-11 (agent): Sysmon event 5 not collected; Security 4688 not collected
where Sysmon is installed (Sysmon 1 has it); a group configuration's own filter is kept. On the dev
PC that is about half the Windows events (17,676 of 36,027 an hour).

Data Flow view (one picture, counts per stage): sources (agents by OS, syslog devices) ->
filter/dedup -> decode (decoders + AI learned parsers) -> enrich (GeoIP, threat intel, Risk
Fabric) -> classify (rules, Sigma, AI triage) -> destinations (ClickHouse, plus forwarding to
Splunk, QRadar, Elasticsearch, syslog; per-tenant syslog forwarding exists, the others are new).
Sub-views in one section: Data Flow, Data Readiness (section 3), ATT&CK Coverage (section 4),
value per event type, storage and cost, forwarding settings. The raw log search ("Telemetry")
stays as an investigation tool, renamed Log Search.

Then:
- a pipeline view: received → decoded → matched rules → stored, with volumes per stage;
- a value score per event type (how often it leads to an alert), with suggested filters the
  tenant admin approves; storage and cost saved shown.

## 6. UEBA (user and entity behaviour) — new capability

Baselines per user and host (logon hours, hosts used, privilege use, data volume) and alerts on
deviations; feeds the posture score and Risk Fabric. Larger piece of work.

## 7. Small extras

Security news feed (from the threat-intel feeds), starred items, incident board (cases by
status), reference knowledge base.

## 8. Predictive Posture: parts still to build

Daily AI summary per report (tenant AI switch respected), "Create case" pre-filled from a report,
per-tenant component weights.

## Order

1. Threat Center home (1) with the sidebar regrouped (2).
2. Data readiness score (3), then ATT&CK coverage (4), which uses it.
3. Posture remaining parts (8).
4. Data engineering view (5), after the event filters are approved.
5. UEBA (6), then the extras (7).

## Menu by product (2026-12-10)

The analyst menu (`layout/sidebar/sidebar.ts`) is Overview, then one section per product, with a
product heading when the client has more than one:

- **Overview** (shared): Overview, My Dashboards, Executive & Access, Integrations, XDR Incidents, XDR Tuning.
- **NDR** (network sensors): Threats (Alerts, Alert Triage, Threat Intel, Attack Map), Network
  (Network, Network Map, Machine Learning, Assets), Detection (Rules, Retrospective, Honeypots),
  Response (SOAR, Evidence), AI (AI Activity), Sensors (System Health, Sensor Setup). A client with
  NDR and no SIEM also gets Identity (UEBA), Threat Feeds and Asset Coverage here.
- **SIEM** (logs): Log Monitoring (Alerts, Alert Triage, Telemetry), Investigate (AI Copilot,
  Investigation), Log Detection (Rules, Sigma, Parsers, Logtest, Retrospective, Suppressions,
  MITRE ATT&CK, Red Swarm), Threat Intel & Identity (Threat Intel, Identity (UEBA), Threat
  Predictions, Threat Swarm, Security Posture), AI Oversight.
- **EDR** (the endpoint agent): Endpoints (Agent Fleet, Asset Coverage, Vulnerabilities), Endpoint
  Response (Active Response, Deception), Integrity & Compliance (FIM, Compliance), Endpoint Risk
  (Intent Radar, Risk Fabric).

The tenant-admin menu follows the same split: NDR (Sensor Setup), Log Sources (Log Sources, Syslog
Devices), EDR (Agent Deployment, Endpoint Policies), Data & AI (Detection Settings, Retention &
Archive, Analyst Insights, Threat Swarm, AI Guardrails).


### EDR is a licence module of its own (2026-12-10)

- **Module `edr`** (`provigil_common::modules::EDR`): the agent's APIs (fleet, inventory, FIM,
  configuration checks, vulnerabilities, endpoint policies, active response, deploy, intent, risk
  fabric, deception) belong to EDR in siem-api `tenancy.rs` `required_module`. XDR incidents, the
  agent list and an alert's process tree accept SIEM or EDR; the shared agentless pages accept NDR,
  SIEM or EDR. The super admin's Tenants page has an EDR switch; a licence's PC limit belongs to EDR.
  The Linux installer sets up the SIEM servers (siem-api, gateway) for EDR too.
- **Nobody loses the agent pages.** Licences issued before 2026-12-10 that name SIEM also cover EDR
  (`modules::with_edr`, applied by auth-service and siem-api). auth-service adds `edr` once to every
  client with `siem` and to every user with the `siem` suite (`db.rs` `edr_module_migration`,
  marker `schema_migrations` 'edr-module').
- **Permissions.** The EDR pages keep their `siem-` permission names (`siem-agents`, `siem-fim`, ...)
  so the pages already given to users stay given; the new `edr` suite grants them and the `siem`
  suite no longer does (`tenancy.rs` `EDR_PERMISSIONS`, `auth.ts` `EDR_PERMISSIONS`). The user
  editor groups them under EDR.
- **Executive & Access** has its own permission, `executive` (`/api/v1/executive`, `/api/v1/audit`),
  not in the default analyst set: management figures and the audit trail are given on purpose.
- Limit: an EDR-only client sees endpoint alerts in XDR Incidents; the SIEM alert console stays SIEM.

### One agent, parts switched by licence (2026-12-10)

There is one agent per operating system (Windows `provigil-agent`, Linux `siem-agent-linux`). It
goes on every PC for SIEM (log collection) and for EDR. The licence picks its parts:

- **Settings.** provigil-gateway adds `"modules": {"siem", "edr"}` to an agent's group settings
  when the client lacks one of them (`core.rs` `settings`, client modules from `ndr.tenants`
  in `cache.rs` `modules_of`). The Windows agent applies it after the group merge and only turns
  parts off (`config.rs` `apply_modules`): without EDR, file integrity, registry, inventory
  (`inventory_enabled`), configuration assessment, rootcheck, osquery, endpoint policies and
  responses; without SIEM, log files, commands and every event channel but Security and Sysmon.
- **Backstop.** The gateway drops events from parts of an unlicensed module (`core.rs`
  `licensed_event`), so an older agent, the Linux agent or a changed one cannot push them in.
- **Fleet.** The agent list, its groups, upgrade and deployment belong to SIEM and EDR
  (`tenancy.rs` `AGENT_PREFIXES`, permission `siem-agents` granted by either suite); the agent's
  EDR parts (inventory, FIM, SCA, rootcheck, vulnerabilities, live response, tamper) need EDR.
  Without EDR the agent page shows only Groups and Upgrade, and Agent Fleet sits in the SIEM menu.
  Changed 2026-12-13, see "SIEM and EDR pages apart" below.
- To check with the Linux agent's developer: whether `siem-agent-linux` honours `modules`; until
  then the gateway's filter holds it to the licence.

### SIEM and EDR pages apart (2026-12-13)

Since SIEM is agentless (collectors), the shared agent permission opened EDR pages to SIEM users.

- **`siem-collectors`** (new): the Collectors page and `/api/v1/siem/collector*`. In the `siem` suite.
- **`siem-agents`** is EDR only: fleet, asset coverage, deception, intent radar, risk fabric. In the
  `edr` suite, no longer in `siem`. Intent, risk and deception APIs now need it (before: any user
  signed in). `siem-agent-deploy` shows under EDR and is still given on its own.
- **`GET /api/v1/agents`** answers either permission; without `siem-agents` it lists only collectors
  and the computers sending through them (`collectors.rs` `keep_collected`).
- **Console.** A page opens only when its product is in the client's licence too (`auth-guard.ts`,
  `auth.ts` `licensedFor`). SIEM-only clients no longer have Agent Fleet in the menu.
- **Existing users.** Users with the `siem` suite get Collectors by themselves. A user who had only
  `siem-agents` for it needs `siem-collectors` from their tenant admin.
- **Open:** a SIEM-only client has no page to remove a retired collector (it was Agent Fleet).
