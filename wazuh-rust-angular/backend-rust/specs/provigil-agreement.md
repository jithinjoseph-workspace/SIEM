# The agreement a client accepts before agents and collectors are installed (2026-12-12)

**Goal (owner):** before ProVigil is installed in a company, the company accepts an agreement that names its licence, the number of devices and the terms, for EDR agents and for SIEM collectors.

## How it works

1. The client's tenant admin opens Agent Deployment. Until the agreement is accepted, the page shows it in place of the install commands and the collector kits.
2. The text is built from the licence: client, modules, number of computers, end date. The SIEM and EDR sections appear only when bought.
3. The admin enters a name and a position, confirms the authority to accept and that the users are informed, and accepts.
4. The acceptance is stored with the whole text, its SHA-256, the console account, the address and the time (`agreement_acceptances`, rows are only added). The signed copy can be downloaded, and every deployment kit carries it as `AGREEMENT.txt`.

## Decisions

| Decision | Reason |
|---|---|
| Enforced at enrollment on the server (`agreement.rs`, `check`) | Every agent and collector enrolls, on Windows and Linux, by command, kit, Group Policy, OVA or package. No installer can skip it, and none had to change. |
| One acceptance per client, not one per PC | Mass deployment is silent: nobody sits at 500 PCs. The company is the party to the agreement; its users get the notice in Annex A. |
| ProVigil's platform admins cannot accept for a client | An acceptance made by the provider proves nothing. |
| Connected computers and reinstalls are never refused | A legal step must not switch protection off. |
| Asked again when a module is added, the licensed number goes up, or `VERSION` changes | Those change what was agreed. A renewal with the same content does not. |
| A test ties the text's hash to `VERSION` | Nobody changes the terms without clients being asked again. |

## API

- `GET /api/v1/deploy/agreement`: the text for this licence, and whether it is accepted.
- `POST /api/v1/deploy/agreement` `{sha256, name, title, authorised, users_informed}`: tenant admin only; `sha256` is that of the text shown.
- Without it, enrollment, `POST /api/v1/deploy/tokens` and `/kit` answer 403 and say what to do.

## Open

- **The wording needs a lawyer** before the first client: liability, governing law, data protection, the notice to employees. An Arabic version is needed too.
- `PROVIDER` in `agreement.rs` is "ProVigil": put the company's registered name there.
- NDR sensors do not enroll here and are not covered by this step.
