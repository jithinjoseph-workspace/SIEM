# ITSM status back to the case

Tender gap row 3.5, line F10 (`tender-oetc-138-gap.md`). Built 2026-12-09.

- Files: `siem-api/src/ticket_sync.rs` and `provigil-common/src/soar/itsm.rs` (`status`, `jira_status`, `snow_status`).
- API: `GET /api/soar/cases/:id/tickets`.
- Page: case page comments and journey.

## How it works

- A ticket a case opens (`POST /api/soar/cases/:id/ticket`) is recorded in `soar_case_tickets`.
- Every 10 minutes each open ticket's status is read:
  - **Jira:** `GET /rest/api/2/issue/{key}`. The status name and resolution are read; the ticket is finished when the status category is "done".
  - **ServiceNow:** `GET /api/now/table/incident?sysparm_query=number={key}`. States 6, 7 and 8 (Resolved, Closed, Canceled) count as finished.
- A change of status becomes a case comment and a journey entry by "ITSM".
- Finished tickets are no longer read.

Choice: the ticket does not close the case. A ticket can close for reasons that are not the incident's end, so an analyst closes the case.

## Tests

`itsm` tests in provigil-common (feature `soar`) cover Jira and ServiceNow status parsing.
