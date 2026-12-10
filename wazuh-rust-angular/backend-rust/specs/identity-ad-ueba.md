# Identity: Active Directory connector, AD security report, user risk

Tender gap rows 2.1, 2.2 and 2.3 (`tender-oetc-138-gap.md`). Built 2026-12-09.

## Parts

| Part | File | API | Console |
|---|---|---|---|
| AD connector | `siem-api/src/ad.rs` | `GET/PUT /api/v1/ad/settings`, `POST /api/v1/ad/sync`, `GET /api/v1/ad/objects?kind=&filter=&q=` | Identity page (`/analyst/siem-identity`), tabs AD connection and Directory |
| AD security report | `siem-api/src/ad.rs` | `GET /api/v1/ad/report` | Identity page, tab AD security report |
| Identity alerts and user risk | `siem-api/src/ueba_identity.rs` (called from `ueba.rs`) | `GET /api/v1/ueba/users?days=7` | Identity page, tab Risky users |

All routes need the SIEM licence module (`tenancy.rs`). Settings and the sync need a tenant admin.

## AD connector

- One connection per client: a domain controller address (`ldaps://`, or `ldap://` in a lab), a read-only bind account, a search base, executive job titles.
- The bind password is sealed at rest with the integration secrets key and is never returned. Saving an empty password keeps the stored one.
- siem-api reads the directory every 6 hours, checking every 10 minutes whether a read is due. "Read now" reads at once.
- The read uses paged LDAP searches of 500 entries.
- Privileged means a member, directly or through nested groups, of one of the built-in admin groups: Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account / Server / Print / Backup Operators, DnsAdmins, Group Policy Creator Owners, Key Admins, Enterprise Key Admins. Nested membership is found with the AD in-chain matching rule. The groups that make an account privileged are kept (`via`).
- Service accounts: managed service accounts, accounts with an SPN, and names starting `svc` or `sa_`, ending `_svc` or containing `service`.
- Executives: the job title contains one of the configured titles.
- Objects are stored in ClickHouse as `siem_ad_objects`, one copy per read. Readers use the latest read. Rows are kept for 30 days.
- Settings are stored in `siem_ad_settings`.

Choice: LDAP over LDAPS rather than an agent on the domain controller. It needs no software on the DC, and one read-only account is enough.

## AD security report

The report runs 14 checks on the latest read. Each check gives a severity, why it matters, how to fix it, and at most 50 accounts (privileged first).

- **Old krbtgt password:** the krbtgt password is more than 180 days old.
- **Stale admins:** enabled privileged accounts that have not logged on for 90 days.
- **Admins with old passwords:** privileged accounts whose password is more than 365 days old.
- **Kerberoastable accounts:** user accounts with an SPN.
- **AS-REP roastable accounts:** accounts that do not require Kerberos pre-authentication.
- **Unconstrained delegation:** accounts and computers with unconstrained delegation. Domain controllers are excluded.
- **Constrained delegation with protocol transition.**
- **Weak Kerberos encryption:** DES only, or RC4 only.
- **Reversible password storage.**
- **Password not required.**
- **Passwords that never expire:** privileged accounts first.
- **AdminSDHolder leftovers:** `adminCount=1` but no longer privileged.
- **Inactive users and inactive computers:** no logon for 90 days.

## Identity alerts (rule ids 930004–930006)

These run in the UEBA pass for each client.

| Rule | Level | Fires when |
|---|---|---|
| 930004 | 12 | A Windows logon (4624) by an account that AD lists as disabled. This is leaver activity. |
| 930005 | 10 | A privileged account's first interactive or remote-desktop logon (type 2 or 10) on a computer in 30 days. The account must have at least 7 days of logon history. |
| 930006 | 12 if privileged or executive, else 10 | Two Microsoft 365 sign-ins by one user that need more than 900 km/h and are 500 km or more apart. This is impossible travel. |

Impossible travel uses the sign-in locations from Microsoft 365. Windows logon events carry no location, so they are not used.

## User risk

Users are ranked by the alerts that name them in the chosen period.

- Each rule a user triggered adds level² × ln(1 + count).
- The sum is multiplied by 1.5 if the account is privileged in AD, and by 1.3 if it is an executive.
- The result is put on a 0–100 scale with 100 · (1 − e^(−raw/300)).
- Each user gets reasons: the top three rules with their counts and levels, plus privileged, executive or disabled.
- AD names are matched case-insensitively, with or without the `@domain` part.

## Not built

- Privileged session view (tender A10).
- Clustering users into peer groups (tender 10, B20).
- Users with no alerts are not ranked (tender A9).
