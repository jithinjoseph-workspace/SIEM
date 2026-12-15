# Two-step sign-in (MFA)

Built 2026-12-14. After the password the user types a 6-digit code from an authenticator app (TOTP,
RFC 6238), or a backup code. Each user turns it on for themselves.

- Pages: `/analyst/security`, `/tenant-admin/security`, `/admin/security` (one page, `two-step.ts`; in
  the user menu), the code step on `/login` (`login.ts`).
- Server: auth-service, `mfa.rs` (codes), `routes/mfa.rs` (requests).

| Request under `/api/auth/mfa/` | Does |
|---|---|
| `POST verify` {mfa_session, code} | Second step of the sign-in; the only one without a token |
| `GET status` | On or off, backup codes left |
| `POST setup` {password} | New secret and QR code; nothing changes yet |
| `POST enable` {code} | Turns it on; answers 10 backup codes, once |
| `POST disable` {password, code} | Turns it off |
| `POST reset/:id` | An admin turns it off for another user |

`POST /api/auth/login` answers 202 `mfa_required` with an `mfa_session` (5 minutes) instead of a token.

## Decisions

| Decision | Reason |
|---|---|
| Own table `user_mfa`, not columns in `users` | `users` is made by the NDR schema and read in many places; the secret should not travel with it |
| Secret and backup codes sealed with `AGENT_KEYS_SECRET` | A copy of the database alone gives no codes. Without the key, setup is refused instead of storing plain text |
| Any error refuses the sign-in | A broken check must not become a way around the code |
| 5 tries in 15 minutes per user, counted before the check | Many guesses at once cannot pass the limit; a new sign-in does not reset it |
| Codes of the step before and after also count | Phone clocks are rarely exact |
| A code works once | Somebody who saw it typed cannot use it again |
| Wrong code is 400, not 401 | The console signs the user out on a 401 |
| Turning it off needs password and code | An open browser alone cannot do it |
| A client's admin resets their analysts, a super admin anyone, nobody themselves | Same rule as the password reset; a super admin who lost the phone needs another super admin (or the command in CLOUD.md) |
| Sign-ins, wrong codes, on, off and reset go to the activity log | The sign-in log on `/analyst/reports-center` reads them |

## Not built

- Forcing it for a client or for everyone.
- Trusted devices ("do not ask again on this PC").
- New backup codes without turning it off and on.
