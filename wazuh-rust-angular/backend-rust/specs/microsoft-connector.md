# Microsoft 365 connector

ProVigil reads a client's Microsoft logs through Microsoft Graph. You set it up once per client.
It needs no agent and no extra server.

Code: `siem-api/src/microsoft.rs`. Sigma mapping: `siem-api/src/sigma.rs` (`azure_fields`).
Service matching: `provigil-common/src/detection/mod.rs`. Console: Log Sources page
(`ndr-ui/src/pages/siem/sources`).

## What it reads

| Log | Graph API | Microsoft licence | Goes to |
|---|---|---|---|
| Entra ID sign-ins | `/auditLogs/signIns` | Entra ID P1 or P2 | event archive + Sigma (`product: azure`, `service: signinlogs`) |
| Entra ID audit | `/auditLogs/directoryAudits` | any | event archive + Sigma (`service: auditlogs`) |
| Defender alerts | `/security/alerts_v2` | Defender (any product) | alerts, as they are |

The Entra ID app needs these application permissions, with admin consent: `AuditLog.Read.All` and
`SecurityAlert.Read.All`.

## API (tenant admins and super admins)

- `GET /api/siem/connectors/microsoft`: returns the settings and each log's state. The secret is never returned.
- `PUT /api/siem/connectors/microsoft` `{azure_tenant, client_id, client_secret?, enabled?}`:
  saves the settings and starts the first read. An empty secret keeps the stored one.
- `DELETE /api/siem/connectors/microsoft`: stops reading and forgets the credentials.
- `POST /api/siem/connectors/microsoft/test`: takes the same body as PUT. It signs in and reads one record from each log. Nothing is stored.

## Design choices and why

- **Microsoft Graph, not the Office 365 Management Activity API or Event Hubs.** One API covers
  sign-ins, audits and Defender alerts. Graph pulls with a client secret, so the client needs no
  Azure subscription, no storage account and no Event Hub. Exchange and SharePoint activity is in the Management Activity API only. It is a later step if a client asks for it.
- **Polling every 5 minutes, with a 15-minute overlap.**
  - Microsoft writes sign-ins and audits several minutes late.
  - Each read starts 15 minutes before the source's cursor and skips ids already sent.
  - The cursor is the newest record sent.
  - The first read goes back 24 hours, and so does a read after a long stop.
  - Results are sorted oldest first, at most 50 pages of 999 records per run. A burst therefore carries over to the next run instead of being lost.
- **Known limit:** the ids already sent are kept in memory. A restart can send the last 15 minutes twice. That gives duplicate events, never gaps. Store the ids if duplicates ever matter.
- **Sign-ins and audits become manager-style events** (`data.microsoft` holds the Graph record).
  They go through `provigil_manager::on_events`, the path agent events take: archive, Sigma,
  endpoint policy and alerts. No second pipeline is needed.
- **Field names follow Log Analytics (`ResultType`, `OperationName`, `DeviceDetail.isCompliant`).**
  SigmaHQ's `rules/cloud/azure` rules use these names, so they work unchanged. The Sigma sync now
  also fetches `rules/cloud/azure`. A rule's `service` must equal the event's log (`signinlogs` /
  `auditlogs`). Before this, an `auditlogs` rule could fire on sign-ins.
- **Defender alerts are not run through Sigma.** Microsoft has already judged them. Each becomes a
  ProVigil alert:
  - level: high 12, medium 8, low 5, informational 3;
  - rule number: 940000–949999, from the alert title, so triage and suppressions group alerts of the same kind;
  - the alert also carries the device, user, IP and MITRE technique when Microsoft gives them.
- **One computer-like entry per client, "Microsoft 365"** (`ms365-<hash>`, `os_type` network).
  Ingest-key sources and syslog devices show the same way, so the archive, the agents list and
  tenancy need no new concepts.
- **Storage:** two ReplacingMergeTree tables in the main database, created by siem-api at start:
  - `ms_connectors`: one row per client;
  - `ms_connector_state`: one row per client and log, holding the cursor, last success, last error and records read.

  The client secret is sealed with `AGENT_KEYS_SECRET`, in the same format as the SOAR credentials.
- **Only clients with the SIEM module are read.**
- **Graph and login URLs can be overridden** (`MS_GRAPH_URL`, `MS_LOGIN_URL`). The tests use this
  for a local stand-in. National clouds, such as US Gov, can use it as well.

## Tests

`cargo test --bin siem-api microsoft azure_sign_in`:
- id validation (the directory id goes into a URL path);
- sign-in event mapping;
- Defender alert mapping;
- token and paging against a local Graph stand-in, with skipping of ids already sent;
- three SigmaHQ-style Azure rules: each matches only its own log.

Not yet tested against a real Microsoft tenant.

## Part 2: Office 365 audit and Azure flow logs (built 2026-12-09)

File: `siem-api/src/ms_activity.rs`. Page: Log Sources (`/analyst/siem-sources`).

### Office 365 Management Activity API

- It uses the same Entra app as part 1. The app also needs **ActivityFeed.Read** on "Office 365 Management APIs".
- The directory id must be the GUID. A domain name is skipped, because the API wants the GUID.
- Three content types are read every 5 minutes, with the Graph sources:
  - `Audit.Exchange`;
  - `Audit.SharePoint` (SharePoint and OneDrive);
  - `Audit.General` (Teams and others).
- The subscription is started on the first read; "already enabled" counts as fine.
- Each read starts 2 hours before the cursor, because content arrives late. Content ids already read are skipped.
- The API keeps 7 days and takes windows of at most 24 hours.
- Records become events with the location `microsoft:o365_<kind>`. They are archived, searchable and run through the ProVigil rules.
- Each source's state shows on the Log Sources page (`o365_exchange`, `o365_sharepoint`, `o365_general`).
- Four checks raise alerts:

| Rule | Level | When |
|---|---|---|
| 930010 | 12 | An inbox rule (`New-InboxRule` / `Set-InboxRule` with ForwardTo, RedirectTo or ForwardAsAttachmentTo) or a mailbox setting (`Set-Mailbox` ForwardingSmtpAddress / ForwardingAddress) forwards mail |
| 930011 | 10 | Mailbox, recipient or folder permission given to someone else |
| 930012 | 10 | One user downloads 200 or more files in one read |
| 930013 | 8 | An anyone-with-the-link sharing link is created |

Choice: these checks are in code, not in Sigma. SigmaHQ's `m365` rules cover the Defender alerts that part 1 already brings in.

### Azure NSG and VNet flow logs

- API: `GET|PUT /api/siem/connectors/azure-flows` (tenant admin).
- A tenant admin adds each flow-log container with a read-and-list SAS address, which is stored sealed. The containers are `insights-logs-networksecuritygroupflowevent` and `insights-logs-flowlogflowevent`.
- Every 10 minutes the container is listed. Blobs changed in the last 3 hours are read, and records already sent are skipped (counts are kept per blob).
- Two kinds of flow go to `ndr_events`, with source `azure`, event `conn` and sensor `azure:<name>`:
  - finished flows (state E, or NSG version 1 allowed), as `SF` with bytes and packets;
  - denied flows, as `REJ`.
- Begin and continuing tuples are skipped. The end tuple carries the totals, just as Zeek writes a connection when it closes.
- The network detections, the network map and the reports then see cloud traffic. This needs the NDR module, because the table is NDR's.

Choice: SAS rather than a storage account key. A SAS can be limited to read and list on one container, with an end date.

Limit: the whole container is listed each run, because flow-log paths have no date prefix. Very large containers would need Event Grid.

### Part 2 tests

`ms_activity` tests in siem-api cover:
- the forwarding and mass-download checks;
- client IP forms;
- NSG version 2 and VNet tuples (end and denied kept, begin and continuing skipped, records already sent skipped);
- container listing;
- the SAS check.

Not yet tested against a real Microsoft tenant or storage account.
