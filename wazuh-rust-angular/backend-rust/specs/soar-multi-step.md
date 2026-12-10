# Multi-step playbooks

Built 2026-12-09 for OETC tender 138/2026, row 1.3 of `tender-oetc-138-gap.md`.

Code:
- `provigil-common/src/soar/flow.rs`: the flow model, conditions, step results, validation and templates.
- `provigil-common/src/soar/actions.rs`: the runner (`run_flow`) and the VirusTotal IP lookup.
- `siem-api/src/soar.rs`: the approval gate for each step, approval of a single step, validation, and the templates endpoint.
- `ndr-engine/src/api/mod.rs`: validation and the templates endpoint.
- `ndr-ui/src/pages/analyst/soar/`: the step editor.

## What a flow is

A playbook whose action type is `multi_step` keeps its flow as JSON in `action_config`:

```json
{ "match": "any",
  "conditions": [{"field": "sigma_tag", "op": "contains", "value": "c2"},
                 {"field": "sigma_tag", "op": "contains", "value": "beacon"}],
  "steps": [
    {"action": "virustotal", "config": {}},
    {"action": "block_ip", "config": {"duration_hours": 72}, "when": {"step": 1, "result": "malicious"}},
    {"action": "create_case", "config": {}, "when": {"step": 1, "result": "malicious"}},
    {"action": "collect_evidence", "config": {}, "when": {"step": 1, "result": "clean"}}
  ] }
```

- **Trigger.** The conditions combine with `all` (AND, the default) or `any` (OR). Each condition uses the same fields and operators as a single playbook. If the playbook's own `cond_field` is set, it counts as one more condition. A flow with no condition at all never fires, so that a flow which blocks or isolates cannot run on every alert.
- **Steps.** Up to 20 steps run in order. A step can run any single-playbook action except another flow. It runs only when its `when` holds:
  - `step` + `result`: an earlier step's result, one of `success`, `failed`, `skipped`, `malicious`, `clean` or `any`. The default result is `success`.
  - `conditions`: alert conditions that must all hold, for example "page on-call only if the severity is CRITICAL".
- **Failure.** By default the flow goes on after a failed step, so a later step can handle the failure (`when: {step: 2, result: failed}`). A step with `"on_failure": "stop"` ends the flow if it fails.
- **"Malicious".** A step says malicious when its detail holds `verdict=malicious` or `"malicious":1`:
  - A network detection's `virustotal` step looks up its outside IP address in VirusTotal (API v3, `last_analysis_stats`) and reports `verdict=malicious` or `verdict=clean`.
  - The SIEM's file-hash lookup reports `"malicious":1`.
- **Records.** Each step is recorded as its own run, named "‹playbook› › ‹n›. ‹action›", with its status and detail. A step that doesn't run is recorded as skipped, with the reason. The flow itself is recorded with a summary, for example "4 of 5 steps run: 2 succeeded, 1 failed, 1 skipped".

## Safety

- **Same approval policy per step.** In the SIEM, each step passes the same policy as a single playbook (`decisions.rs`, through `SoarStore::soar_gate_step`):
  - steps that ask for approval, and identity and mail actions, wait for an admin;
  - blocks and isolations follow the block and isolation policy.

  A gated step is recorded with the gate's status, and later steps can depend on that status.
- **Approving one step.** An approval for a step carries the id `<playbook id>#<step>`. Approving it runs that one step (`flow::find_step`), not the whole flow again.
- **Checked on save.** Both APIs validate a flow before saving it:
  - at least one step and at most 20;
  - a step can only depend on an earlier step;
  - result names must be known ones;
  - there can be no flow inside a flow;
  - every webhook URL passes the same address check as a single playbook.

## Templates

`GET /api/soar/native/templates` is served by the SIEM API, and the NDR engine serves the same list. It offers 5 ready-made flows. A click fills the editor, and the admin checks the integrations and saves. Nothing is created on its own.

| Template | Trigger | Steps |
|---|---|---|
| Ransomware | tag contains `ransom` | evidence → block (72 h) → case → PagerDuty if CRITICAL |
| Brute force | tag contains `brute` or `credential-stuffing` | VirusTotal → block if malicious → case if clean → Slack if the block failed |
| Phishing | tag contains `phish` | evidence → case → Jira → e-mail if Jira failed |
| Command and control | tag contains `c2` or `beacon` | VirusTotal → block and case if malicious → evidence if clean |
| Exfiltration | tag contains `exfil` | evidence → case → block if score ≥ 80 → Teams |

## Console

The SOAR page's playbook editor has a **One action / Multi-step flow** switch. Flow mode has:
- a condition list with AND or OR;
- numbered step cards, each with an action, "run always / if step N succeeded, failed, says malicious, …", step conditions, the settings the action needs (webhook URL, recipient, block hours, needs approval), move up and down, remove, and "stop the flow if it fails".

The playbook list shows a flow's conditions and its steps, for example "1. virustotal → 2. block_ip (if 1 malicious)". Next to the starter playbooks there is a row of template buttons.

## Design choices

- **A new action type, not new columns.** NDR and SIEM share `soar_native_playbooks` and the `SoarNativePlaybook` struct. Keeping the flow in `action_config` needs no schema migration on either side, and old playbooks are untouched.
- **One runner in `provigil-common`.** NDR detections and SIEM alerts run the same code. Each step goes through the existing `execute_action`, so every action, integration lookup and run record works the same in a flow as in a single playbook.
- **Steps go on after a failure by default.** That makes "on failure, do X" a plain step. A step that must not be skipped past says "stop".
- **Malicious or clean comes from the step's detail.** The VirusTotal lookups already returned text and JSON, so a fixed marker keeps the action interface (status, detail) unchanged.

## Not done yet

- **EDR, NAC and switch-port steps:** gap row 1.4.
- **Approval for NDR playbooks.** The NDR engine has no approval policy, for single playbooks or flows. A `require_approval` step on an NDR detection runs at once (this was already true before flows).
- **One case per alert in NDR.** The NDR engine's "one case per alert" rule (`actions_to_run`) looks at the playbook's own action. A flow that creates a case and a single `create_case` playbook firing on the same alert can therefore open two cases. Case grouping usually joins them.
