# Access reports and executive comparison

Gap row 4.2. It covers tender lines H3 (entitlements, user activities, activity log) and H6 (executive dashboard compared with the past).

In the console it is the page **Executive & Access** (`/analyst/reports-center`, Overview group), built in `ndr-ui/src/pages/siem-ai/reports/reports-center.ts`. Every user sees the executive tab. The three access tabs are for client admins and super admins.

## Activity log

Table `activity_log` in the platform database (`CLICKHOUSE_DB`): one row per action, kept 400 days and partitioned by month.

| Written by | What |
|---|---|
| auth-service `routes/login.rs` | Every sign-in attempt: success, wrong user name or password, account or client disabled, account locked |
| siem-api `tenancy.rs` (auth middleware) → `activity.rs` `record` | Every console call except reads (create / run, change, delete), every refused call (401 or 403), and every download (PDF, export, CSV, PCAP) |

Each row records the time, client, user, role, action, method, path, result code and address (X-Forwarded-For). Query strings are not stored, since they can carry tokens. Rows are written with ClickHouse `async_insert`, so the request does not wait and ClickHouse batches the rows. Agent and public calls are not logged.

## Reports

Code: `siem-api/src/activity.rs`. Each report is for the caller's own client, and a super admin can pick a client. `format=csv` downloads the report as a CSV file. Cells that start with `= + - @` get a leading `'`, so a spreadsheet does not run them as formulas.

| API | Report |
|---|---|
| `GET /api/v1/audit/entitlements` | Every user of the client: role, pages, active or disabled, created, last sign-in, changes in the last 90 days. Review flags: admin, disabled, never signed in, dormant (no sign-in for 90 days), no recovery e-mail. Read from auth-service's `users` table; password hashes and secrets are never read |
| `GET /api/v1/audit/user-activity?days=30` | Per user: sign-ins, failed sign-ins, changes, downloads, refused calls, last seen, last address |
| `GET /api/v1/audit/activity?hours=&user=&action=` | The log itself, newest first, up to 20,000 rows |

## Executive comparison

Code: `siem-api/src/executive.rs`. API: `GET /api/v1/executive/compare?days=7&earlier=YYYY-MM-DD`.

The report compares the last `days` days with an earlier period of the same length. That period is the one just before, or one that ends on the `earlier` date. The figures are:

- alerts, high alerts (level 10–12), critical alerts (level 13+) and hosts with high alerts;
- network detections, and those rated high or critical;
- cases opened and closed, and the mean hours to close;
- the posture score on the last stored day of each period;
- the top 5 rules (level 7+).

The page colours each change by whether it is better or worse, and says so in text for screen readers.

## Choices

- **One log table for sign-ins and console actions.** Both services use the same ClickHouse database by default, so one query shows a user's whole trail. auth-service gained one table and one call, and its login flow is otherwise unchanged.
- **Last sign-in comes from the log.** auth-service's `last_login` column defaults to the creation time. The log is used first; `last_login` is used only when it differs from the creation time.
- **Reads are not logged.** Logging every read would multiply the rows many times over. Downloads are logged, because they carry data out of the console.
