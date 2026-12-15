# Modules, combinations, roles and blocking

Status: all seven steps of the build order are built (2026-12-14). Not built: the conditions "ports" and
"user risk" (end of step 4).

Goal: a client sees and can do only what its licence has, in the console and on the server. Every
module can be sold alone or in any combination.

## Decided by the owner (2026-12-14)

1. Analysts may block and isolate, with the tools of the modules the client has.
2. Viewers see alerts and cases (view only).
3. UEBA is a licence module of its own (`ueba`). TIP is the existing `threat_intel`.
4. Any module alone or combined. Example: NDR + SOAR gets only NDR's response tools and
   integrations, nothing of SIEM or EDR.
5. Other vendors' EDR (Defender, CrowdStrike, SentinelOne) from SOAR only with our `edr` (strict; built in
   step 4).
6. Asset Coverage is an EDR page only. NDR clients keep Assets.

## One rule instead of a table of combinations

Six modules make 63 combinations, so combinations are never written in code. Each page, API,
integration, playbook action and playbook condition names the module it needs. What a client gets is
the sum of its modules. The check is the same function everywhere (`provigil-common` `modules.rs`).

A thing that needs two modules names both (`soar` and `ndr`). A thing two modules share names
alternatives (`siem|edr`).

## Pages

| Module | Pages |
|---|---|
| `ndr` | Alerts, Alert Triage, Attack Map, Network, Live, Network Map, Machine Learning, Assets, Rules, Retrospective, Honeypots, Evidence, System Health, Sensor Setup; with `ai`: AI Activity, AI Report |
| `siem` | SIEM Overview, Alerts, Alert Triage, Telemetry, Collectors, Investigation, Rules, Sigma, Parsers, Logtest, Retrospective, Suppressions, MITRE ATT&CK, Red Swarm, Threat Predictions, Security Posture; with `ai`: AI Copilot, AI Oversight |
| `edr` | Agent Fleet, Asset Coverage, Vulnerabilities, Active Response, Deception, File Integrity, Compliance, Intent Radar, Risk Fabric |
| `soar` | Cases, Case details, Playbooks, Integrations, Activity, Blocks, Isolations, Identity |
| `threat_intel` (TIP) | Threat Intel, Threat Feeds, Threat Swarm |
| `ueba` | Identity (UEBA) |
| every client | Overview, Integrations, Executive & Access, Settings, Support, Security |
| `siem\|edr` | XDR Incidents, XDR Tuning |

Client admin pages: Sensor Setup (`ndr`); Analyst Insights, AI Guardrails (`siem`; AI Guardrails
also `soar`, it holds the approval policy); Agent Deployment, Endpoint Policies (`edr`); Threat Swarm
(`threat_intel`); Log Sources, Syslog Devices, Retention (`siem|ueba`).

## Who can block what

| Where the block happens | Tool | Needs | Today |
|---|---|---|---|
| On the PC | block an IP, isolate the PC, kill a process, quarantine a file | `edr` | Works from Active Response and the agent page; counts when the agent confirms it. Isolate, kill and quarantine: Windows only |
| On the network, by our sensor | reset the connection (TCP RST), cut a device off (ARP) | `ndr` | Works from the alert page and playbooks, with the sensor beside the server. A reset ends one connection once; it is not a lasting block |
| Customer's firewall or cloud | pfSense, FortiGate, PAN-OS, OPNsense, REST; AWS, Azure, GCP | `soar` + (`ndr`, `siem` or `edr`) | Works |
| Customer's switch or NAC | quarantine VLAN, shut the port; Cisco ISE, ClearPass | `soar` + `ndr` | Works |
| User account and mail | disable the user, sign out (Entra ID, AD); quarantine an e-mail (Microsoft 365) | `soar` + (`siem` or `ueba`) | Works for SIEM alerts |
| Customer's other EDR | Defender, CrowdStrike, SentinelOne | `soar` + `edr` | Works |

**SIEM alone cannot block.** It has no program on the PCs. A collector only collects: its responses
are switched off by `apply_modules` in the agent. With SOAR, SIEM blocks at the customer's firewall or
cloud and disables accounts. Blocking on the PC itself needs EDR.

A module's own tool works without SOAR (EDR on the agent, NDR at the sensor). SOAR adds playbooks,
approval flows, cases and other vendors' tools.

## SOAR contents per module

| SOAR part | Every SOAR client | + `ndr` | + `siem` | + `edr` | + `threat_intel` | + `ueba` |
|---|---|---|---|---|---|---|
| Integrations | Slack, Teams, Discord, webhook, PagerDuty, Telegram, e-mail, Jira, ServiceNow, Shuffle, syslog | firewalls, cloud, switches, NAC | firewalls, cloud | firewalls, cloud, other EDRs | VirusTotal, Maltiverse | (Entra ID and AD are connectors, set up under Log Sources) |
| Playbook actions | notify, ticket, create case | block IP (sensor, firewall), isolate (ARP, VLAN, cloud), switch port, NAC, collect evidence | block IP (firewall, cloud), disable user, sign out, quarantine e-mail | block IP on the PC, isolate the PC, other EDR | look-ups | disable user, sign out |
| Playbook conditions | score, severity, source IP, destination IP, country, tag | ports | rule level, id, group, log location | agent name, rule level, id, group | on a threat list | user risk (new) |
| Cases come from | manual | network detections | log alerts | host alerts | - | identity alerts |

Alone, SOAR is manual cases, tickets and notifications.

## What combinations add

| Combination | Extra over the single modules |
|---|---|
| NDR + SOAR | Automatic response on network detections. No SIEM or EDR actions |
| SIEM + SOAR | Automatic response on log alerts at firewall, cloud and accounts. Nothing on the PC |
| EDR + SOAR | Automatic response on the PC |
| NDR + SIEM | XDR incidents join network detections with log alerts |
| NDR + EDR | XDR incidents join network with PC alerts; a device found on the network that has our agent can be isolated by the agent |
| SIEM + EDR | XDR incidents; PCs' logs come through collectors, endpoint data through the agent |
| NDR + SIEM + SOAR | NDR + SOAR and SIEM + SOAR together, one case list. Nothing on the PC |
| NDR + EDR + SOAR | Network, PC, firewall and switch. No log pages, no account actions unless UEBA |
| NDR + SIEM + EDR | All detection and XDR. No playbooks or cases page |
| NDR + SIEM + EDR + SOAR | Every response tool |
| + TIP | The client's own feeds and look-ups checked against the alerts of the modules it has. The built-in block lists of NDR and SIEM detection stay without TIP |
| + UEBA | User behaviour from sign-in logs. Without SIEM the client still gets the log source pages to send AD, Entra ID and Microsoft 365 logs; with EDR also the PCs' sign-ins (the agent sends the Security channel) |
| + AI | AI triage, copilot and reports inside the modules it has; no page alone |

Alone: TIP is the feeds and look-ups, with nothing to match against. UEBA alone needs at least one
sign-in log source.

## Roles

Full = see and change; Work = handle alerts, cases and responses, not the setup; View = see only.
Defaults for new users; the client admin can change a user, never beyond the licence. Existing users
keep their pages.

| Pages | Senior analyst | Analyst | Viewer |
|---|---|---|---|
| Alerts, Alert Triage, SIEM Overview, Cases, XDR Incidents | Full | Work | View |
| Attack Map, Network, Live, Network Map, Assets | Full | Work | View |
| Machine Learning, Evidence, AI pages, Telemetry, Investigation, Logtest, File Integrity, Intent Radar, Risk Fabric, Identity (UEBA) | Full | Work | - |
| Active Response, Blocks, Isolations, Identity actions | Full | **Work** (decision 1) | - |
| Agent Fleet, Asset Coverage, Vulnerabilities, Compliance, MITRE ATT&CK, Predictions, Posture, Threat Intel, Feeds, System Health | Full | View | View |
| NDR Rules, SIEM Rules, Sigma, Suppressions, Collectors, Playbooks, Deception, Threat Swarm | Full | View | - |
| Retrospective, Honeypots, Parsers, Red Swarm, AI Oversight, XDR Tuning, SOAR integrations | Full | - | - |

Analysts' blocks pass the same checks as today (`decisions.rs` `gate_manual`: protected addresses are
refused, everything is recorded). The client admin has the admin pages of its modules; the super admin
runs the platform.

## What is wrong today

Points 1, 2 and 8 are fixed in step 1, and the licence part of 3; the rest of 3, 4 and 5 in step 5.

1. **SOAR licence not checked on automatic work.** The SIEM server runs playbooks for a client without
   `soar` (`soar.rs` `run_playbooks`). The NDR engine does check.
2. **NDR engine's SOAR addresses** check `ndr`, not `soar`, and no page permission at all: any signed-in
   user of an NDR client can call them.
3. **EDR not checked when SOAR or an XDR incident acts on an agent** (`response.rs`, `xdr_engine.rs`).
   The agent itself refuses, but the console can show the IP as blocked: the record says active once the
   command is sent.
4. **NDR's sensor block and isolate buttons do not work** from the console (see the table above).
5. **NDR playbooks have no approval step**; the SIEM's have one.
6. **The SOAR page shows all 30 integrations and every action** to every client. Fixed in step 4.
7. **SOAR and TIP have no menu of their own**; EDR + SOAR shows no SOAR. Fixed in step 3.
8. **Threat feed API** answers without `threat_intel`; **UEBA API** answers with any of NDR, SIEM, EDR
   and needs no page permission. Fixed in steps 1 and 2.
9. **Console routes** check the licence for SIEM and EDR pages only; client admin pages are only hidden. Fixed in step 3.
10. **An empty module list means everything.** It must mean nothing, once every client has a list. Fixed in step 7.
11. **View only does not exist**: a user has a page or not. Fixed in step 6.
12. **The super admin's new-user form** gives NDR pages only. Fixed in step 6.

## Build order

Each step is tested and usable alone.

| Step | Work | Main files |
|---|---|---|
| 1. Close the holes | Wrong points 1, 2, 3, 8: licence and permission checks on the server, on requests and in background work. Built | `tenancy.rs`, `soar.rs`, `response.rs`, `taxii.rs`, `swarm.rs`, `ticket_sync.rs`, NDR `api/mod.rs` |
| 2. UEBA module | `ueba` in `modules.rs`; existing clients with SIEM or NDR get it once, as EDR did (`edr_module_migration`); licences issued before keep it; licence form; log intake for UEBA. Built | `modules.rs`, auth-service `db.rs`, `ueba.rs`, `log_intake.rs`, `syslog.rs`, `tenancy.rs`, tenants page |
| 3. One page list | One file in the console names every page with its module, permission and menu place; menu, route check and user form read it; six menus. Built | `pages.ts`, `pages.spec.ts`, `app.routes.ts`, `sidebar.ts`, `auth.ts`, `auth-guard.ts`, `navbar.ts`, `tenant-permissions.ts`, both layouts |
| 4. SOAR by module | Integrations, actions and conditions name their module; the page hides the others and the server refuses them, also in playbooks saved before. Built | `soar/needs.rs`, `soar.rs`, `response.rs`, `soar_identity.rs`, NDR `soar/mod.rs` and `api/mod.rs`, `soar.ts`, `integrations.ts` |
| 5. NDR response | Sensor buttons go to the NDR engine; approval for NDR playbooks; "isolate the host" for network detections (today only for log and PC alerts); a block on an agent counts only when the agent confirms it. Built | `soar/handoff.rs`, `ndr_link.rs`, `agent_confirm.rs`, `response.rs`, `decisions.rs`, NDR `soar/respond.rs` and `api/mod.rs`, `api.ts`, `soar.ts`, `alerts.ts` |
| 6. Roles | Full / Work / View, refused on the server too; new defaults; super admin form. Built | `access.rs`, `page_rules.rs` (siem-api and NDR engine), `tenancy.rs`, auth-service `users.rs`, both users pages |
| 7. Empty list means nothing | Fill the list of every client first. Built | `modules.rs`, auth-service `db.rs`, `licence.rs`, gateway `cache.rs`, `auth.ts` |

Tests: every module alone, the combinations above and all six together, checked against every page and
API (a generated table, so a new page without a module fails the test). One real run per module: a
test client with that licence only.

Losing a module hides its pages and stops its work. Data is kept for its retention time, saved
playbooks with a missing module are shown as "needs EDR" and do not run. Blocks already active are
lifted at their time as today.

## Step 1, what was built

- Without `soar`: playbooks and approved steps do not run, tickets are not synced, firewalls, switches
  and cloud are not used. Without `edr`: no command goes to an agent, whoever asks (console, playbook,
  XDR, approval, engine rules, Intent, Deception). Lifting a block or isolation always works.
- Without `threat_intel`: feeds are not polled, the TAXII sharing server refuses, Threat Swarm sends and
  matches nothing, and the feed addresses refuse.
- `/api/v1/soar` and `/api/xdr` had no module or permission; UEBA, AD, feeds and assets had no permission.
- The NDR engine checks `soar` and `threat_intel` with their page permissions. Its block and isolate
  addresses needed `soar` until step 5, which opened the sensor's own part to `ndr` alone.
- Asset Coverage is in the EDR menu only.

Left for later steps: many SIEM read addresses (alerts, events, posture, groups) check the module but not
the page permission (built in step 6).

## Step 2, what was built

- `ueba` is a licence module and a page permission of its own; the SIEM suite permission does not give it.
- Nobody loses it: at the first start of the sign-in service, clients with SIEM or NDR get the module and
  users with the SIEM suite, SIEM alerts or NDR alerts get the page, once. Licences issued before
  2026-12-15 00:00 UTC with SIEM or NDR include it. From then on a licence must name it.
- Taking in logs (ingest keys, syslog, Microsoft 365, connectors, history import) needs SIEM or UEBA, on
  requests and in background work. Syslog lines of a client without either are dropped. NDR or EDR alone
  no longer gets the log source pages.
- Azure flow logs are network flows, so NDR keeps their address (page: step 3).
- The gateway needs no change: an EDR agent already sends the Security channel, which holds the sign-ins.
  Collectors stay a SIEM part; UEBA without SIEM takes sign-in logs without an agent.
- Menu: UEBA has its own heading.

## Step 3, what was built

- `pages.ts` names every page of the analyst and client admin consoles with its module, permission and
  menu place. The two menus, the route check, the search bar and the user form read it. `pages.spec.ts`
  fails when a route is not in it, and when a module alone opens another module's page.
- Six product headings: NDR, SIEM, EDR, SOAR, Threat Intelligence, UEBA. A heading shows when the client
  has more than one product. Overview, Executive & Access, Integrations and XDR stay above them.
- Typing an address no longer opens a page outside the licence, for client admins too.
- Threat Intel (the look-up page) also needs NDR, because the NDR engine answers it. Threat Feeds and
  Threat Swarm work with Threat Intelligence alone, with the `intel` or the SIEM alerts permission.
- AI Guardrails opens with SIEM or SOAR (the approval policy). Retention opens with SIEM or UEBA; its
  addresses asked for SIEM only.
- Azure Flow Logs has its own client admin page under NDR, and stays on Log Sources.
- Moved: Evidence to NDR Detection, Security Posture to SIEM Investigate, Threat Predictions to SIEM Log
  Detection.

## Step 4, what was built

- `soar/needs.rs` is the one table: each integration, playbook action and condition with its module, as in
  "SOAR contents per module". Both servers and the console read it; a test compares it with that table.
- The console asks the server which tools the client lacks (`GET /api/soar/tools`) and does not offer them:
  integrations, actions, conditions, starter playbooks, ready-made flows, ways to block and isolate, the
  Users & Mail tab. The Integrations page follows the same modules.
- The server refuses them: saving, testing or switching on an integration; saving a playbook; blocking,
  isolating or disabling a user by hand; an approved step.
- A saved playbook that needs a missing module shows "Needs EDR" and does not run at all, also when only one
  step or condition needs it: a block must not run without the check put before it. It can be switched off
  or deleted. Integrations are the same, so stored passwords can be removed.
- Lifting a block, releasing a PC, restoring an e-mail and enabling a user again always work.
- Isolating is for NDR and EDR. SIEM with SOAR blocks at the firewall and cloud but does not isolate.
- Disabling an Active Directory user also needs EDR, because our agent on the domain controller does it.
- The NDR engine checks SOAR for every playbook and notification. One of its two paths did not.

Not built, still plan: the conditions "ports" (NDR) and "user risk" (UEBA).

## Step 5, what was built

- **Who does what.** The NDR engine uses the sensor, the SIEM server everything else: guardrails, approval
  records, firewalls, clouds, switches, PC agents. The approval records are one chain with one writer, so
  the engine must not write them. The two servers ask each other through Valkey (`soar/handoff.rs`), which
  both already use. A question nobody takes in 10 seconds is withdrawn; no answer means nothing is done.
- **NDR playbooks pass the guardrails** before they block, isolate or contain: protected addresses are
  refused, limits per hour and weak evidence wait for an admin on the same approval list as SIEM actions.
  The risk score (0 to 100) is read as an alert level (0 to 15). An approved action runs in the engine.
- **Isolate for network detections.** The target is the internal address of the detection. Order: switch,
  cloud, our agent on that PC, then the sensor.
- **Cut connection** on the NDR alert page needs `ndr` only. It resets one TCP connection and is not listed
  as a block, because the device can connect again. Blocking an address for hours is done at the firewall or
  cloud and needs `soar`.
- **Blocks and Isolations** show the lists of both servers and say when one did not answer. Lifting goes to
  the server that holds the item, and the record changes only after the lift worked.
- **A block or isolation on a PC** is "sent" until the agent's own response log confirms it, then active or
  failed. No answer in about a day: "not confirmed". A firewall block is active at once.
- Removed: the example records on Active Response, and the "active" record for a PC that has no agent.
- The sensor refuses to isolate the gateway, itself, or a device outside its own network.

Limits: only the sensor beside the server (`NDR_AGENT_URL`) can cut or isolate; remote sensors cannot yet. A
sensor that restarts forgets its ARP isolations, while the record stays until it is restored.

## Step 6, what was built

- **Levels.** A permission is stored as `alerts:view`, `alerts:work` or plain `alerts`, which is Full. So
  existing users keep what they had. A viewer never gets more than View, whatever is stored.
- **One rule per address.** Each server has a table (`page_rules.rs`) that names the page and level of every
  address. An address without a rule is refused, and a test fails when a new route has none.
- **Reading needs View, changing needs Work or Full**, as in the Roles table. Super admin and client admin
  are not limited by pages, only by the licence.
- **The server holds the defaults** (`access.rs`); both user forms read them. Changing the role in the form
  fills in that role's defaults.
- **Who may give which role.** Client admin: senior analyst, analyst, viewer, for users of its own client.
  Super admin: also client admin and super admin. Any other role name is refused. A client admin cannot
  change another client admin.
- **A change ends the user's sign-ins** (role, pages, password, disable, delete), so it counts at once.
- A user with no pages ticked is stored as `none`, not as an empty list.
- **Console:** change buttons are hidden below the needed level, the page says "View only", and a refused
  change shows a message.
- Analysts still see which ticket systems are set up, so they can open tickets. Only names are sent, not
  the settings.

Holes this closed:

- Any signed-in user of an NDR client could start or stop the server's sensor, and change its interface,
  thresholds and rules.
- A client admin could create a user with role `admin`, which the servers treated as platform admin.
- The live alert streams went to every signed-in user of the client.
- Some sensor addresses of the NDR engine skipped the check for ended sign-ins and disabled users.

Limits:

- The Threat Intel and Agent Fleet permissions also open Threat Swarm and Deception to look at, so a viewer
  sees them although the Roles table says "-".
- Live response needs Full on Agent Fleet. An analyst with Work on Active Response can act from the agent page.
- An open SIEM live stream stays open until it disconnects, also when the user lost access meanwhile.
- Fixed afterwards (2026-12-14): deleting a shared NDR rule as the default organisation removed it for every
  client, and as another client switched it on again. Now a shared rule is only switched off for the client
  that deletes it; a client's own rule is deleted.

## Step 7, what was built

- **An empty module list means nothing**, on every server, in the agent gateway and in the console. Only the
  super admin is not limited. A client without modules can sign in and sees no product page.
- **Nobody loses a page by it.** At the first start of the sign-in service, clients without a list get every
  module, once. A list that an admin empties later stays empty. A new install has nothing to fill.
- **Old licences** without a module list (issued before 2026-12-15 00:00 UTC) still cover every module. New
  ones cannot be issued without a module.
- **A client the servers cannot find, or whose modules cannot be read at sign-in, gets nothing.** Before, it
  got NDR (and AI).
- **One exception:** while a server has not read any client yet (the database answers late at a start), logs
  and agent data are taken for every client, so nothing is lost. Signed-in users are still held to their list.
- The console no longer guesses the modules from the product that is installed.

Limits:

- A user already signed in keeps the modules of the sign-in until it is renewed (an hour at most by default).
- A new client made in the console starts with SIEM and NDR; the super admin sets the others.
- In an upgrade with an unfilled client, the gateway drops that client's agent data until the sign-in service
  has started once. Start the sign-in service first.
