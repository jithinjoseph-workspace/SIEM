# Asset coverage, inventory and zones

Tender gap row 3.1 (`tender-oetc-138-gap.md`). Built 2026-12-09.

- File: `siem-api/src/asset_coverage.rs`.
- Page: Asset Coverage (`/analyst/siem-coverage`).
- API:
  - `GET /api/v1/assets/coverage`;
  - `GET|POST /api/v1/assets/inventory`;
  - `POST /api/v1/assets/users`.
- The POST routes need a tenant admin.

## Coverage

Each device is built from four sources:
- the network sensors' assets (last 30 days);
- the agents;
- the computers from the latest Active Directory read;
- the client's own inventory.

Matching rules:
- An agent matches a network asset by IP address, or by short host name (`pc01.corp.local`, `PC01`, `PC01$` all become `pc01`).
- An AD computer matches by short name.

Status:

| Status | Meaning |
|---|---|
| managed | has an agent |
| ad_only | domain member without an agent |
| unmanaged | seen only on the network |
| not_seen | in the inventory, never seen |

## Inventory CSV

- Columns: `ip` (an address or a CIDR), `name`, `owner`, `criticality` (1–5 or low / medium / high / critical), `zone`, `notes`.
- Each import replaces the previous one.
- A device's zone and owner come from its own row, else from the most specific CIDR that holds it.
- If no row matches, the zone is the sensor's subnet role.

## Users CSV (clients without AD)

- Columns: `user`, `email`, `name`, `title`, `department`, `privileged`, `service`, `executive`, `enabled` (yes / no; enabled defaults to yes).
- The users join the directory data (`siem_ad_objects`, marked `csv:`), so UEBA weighs privileged and executive users the same way.
- A later AD read keeps imported users that AD does not have.

## Tests

`asset_coverage` tests in siem-api cover CSV quoting and headers, the most specific CIDR, and every status.
