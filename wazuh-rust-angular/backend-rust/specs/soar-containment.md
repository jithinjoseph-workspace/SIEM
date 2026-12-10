# Containment through the customer's tools

Built 2026-12-09 for OETC tender 138/2026, row 1.4 of `tender-oetc-138-gap.md`.

Code:
- `provigil-common/src/soar/contain.rs`: the three actions.
- `siem-api/src/decisions.rs`: the approval rule.
- The SOAR page: integrations and actions.

Three playbook actions, each usable alone or as a step of a multi-step flow (`soar-multi-step.md`).

| Action | Integration types | What happens |
|---|---|---|
| `edr_isolate` | `defender_endpoint`, `crowdstrike`, `sentinelone` | **Defender:** app token (client credentials), the machine seen with the IP in the last 15 minutes (`findbyip`), then a Full isolation with a comment. **CrowdStrike:** OAuth2 token, the device with that `local_ip`, then the `contain` action. **SentinelOne:** the agent with exactly that interface address, then a network disconnect. |
| `nac_quarantine` | `cisco_ise`, `clearpass` | **Cisco ISE:** the ERS `ancendpoint/apply` call with the configured ANC policy for the IP. **ClearPass:** OAuth2 token, then a change of authorisation for the IP's session with the quarantine enforcement profile. |
| `switch_port_shutdown` | `cisco`, `snmp` (switch integrations) | SNMP walks the ARP table (the switch itself, or the `arp_host` router) for the MAC, then the MAC table (Q-BRIDGE, else BRIDGE) for the bridge port, then `dot1dBasePortIfIndex`, and sets `ifAdminStatus.<ifIndex>` to down (2). |

**Which host.**
- A SIEM alert: the agent's host.
- An NDR detection: the internal address of the flow.
- `config.target` (`src`, `dst`) can override this.
- `config.vendor` or `config.integration_id` picks the integration when there is more than one.

**Safety.**
- **No guessing.** If the EDR finds 0 or several hosts for the IP, the action fails and says so; it never picks one.
- **No uplinks.** A switch port with more than `max_macs_on_port` (default 2) MAC addresses behind it is never shut.
- **Approval in the SIEM.** These actions count like identity actions: they wait for an admin's approval unless the AI guardrails allow them automatically. On NDR detections they run at once (the NDR engine has no approval policy yet).
- **Secrets stay sealed.** `client_secret` was added to the sealed integration keys, next to `password`, `api_token` and `community`.
- **TLS.** On-premises appliances use the same `ca_cert` / `tls_insecure` fields as the other on-premises integrations.

**Undo.** This is by hand in each tool for now: release the isolation in the EDR, clear the ANC policy, or set `ifAdminStatus` back to 1 (the run's detail says which port).

**Not done yet.**
- **FortiNAC:** no API access to test against.
- **Undo buttons.**
- **NDR approval policy.**
- **Windows hosts:** the SNMP tools (`snmpwalk`, `snmpset`) are in the Docker images (`snmp` package). On a Windows host running siem-api natively they must be installed separately.
