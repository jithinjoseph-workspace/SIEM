//! The modules each SOAR tool needs besides `soar`: the one table for both servers and the console
//! (`GET /api/soar/tools`). A tool not listed is for every SOAR client (notifications, tickets,
//! cases). Each entry must hold; "ndr|edr" means one of them.
//! Lifting a block or an isolation is never checked here: it always works.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::{flow, SoarNativePlaybook};
use crate::modules::{client_has, names, EDR, NDR, SIEM, THREAT_INTEL};

type Needs = &'static [&'static str];

const ANY_DETECTION: &str = "ndr|siem|edr";
const ACCOUNTS: &str = "siem|ueba";

const INTEGRATIONS: &[(&str, Needs)] = &[
    ("pfsense", &[ANY_DETECTION]),
    ("fortinet", &[ANY_DETECTION]),
    ("panos", &[ANY_DETECTION]),
    ("opnsense", &[ANY_DETECTION]),
    ("rest", &[ANY_DETECTION]),
    ("aws_sg", &[ANY_DETECTION]),
    ("azure_nsg", &[ANY_DETECTION]),
    ("gcp_vpc", &[ANY_DETECTION]),
    ("unifi", &[NDR]),
    ("cisco", &[NDR]),
    ("aruba", &[NDR]),
    ("snmp", &[NDR]),
    ("cisco_ise", &[NDR]),
    ("clearpass", &[NDR]),
    ("defender_endpoint", &[EDR]),
    ("crowdstrike", &[EDR]),
    ("sentinelone", &[EDR]),
    ("virustotal", &[THREAT_INTEL]),
    ("maltiverse", &[THREAT_INTEL]),
];

const ACTIONS: &[(&str, Needs)] = &[
    ("block_ip", &[ANY_DETECTION]),
    ("isolate_host", &["ndr|edr"]),
    ("collect_evidence", &[NDR]),
    ("nac_quarantine", &[NDR]),
    ("switch_port_shutdown", &[NDR]),
    ("edr_isolate", &[EDR]),
    ("entra_disable_user", &[ACCOUNTS]),
    ("entra_revoke_sessions", &[ACCOUNTS]),
    // our agent on the domain controller runs it
    ("ad_disable_user", &[ACCOUNTS, EDR]),
    ("quarantine_email", &[SIEM]),
    ("virustotal", &[THREAT_INTEL]),
    ("maltiverse", &[THREAT_INTEL]),
];

const CONDITIONS: &[(&str, Needs)] = &[
    ("threat_intel", &[THREAT_INTEL]),
    ("rule_level", &["siem|edr"]),
    ("rule_id", &["siem|edr"]),
    ("rule_group", &["siem|edr"]),
    ("agent_name", &[EDR]),
    ("location", &[SIEM]),
];

fn find(table: &[(&str, Needs)], key: &str) -> Needs {
    table.iter().find(|(k, _)| *k == key.trim()).map_or(&[], |(_, n)| *n)
}

/// What a client with these modules lacks, for people ("EDR", "SIEM or UEBA and EDR"); None when it
/// has everything.
fn missing(needs: impl IntoIterator<Item = &'static str>, modules: &[String]) -> Option<String> {
    let mut lacks: Vec<String> = Vec::new();
    for n in needs {
        let name = names(n);
        if !n.split('|').any(|m| client_has(modules, m)) && !lacks.contains(&name) {
            lacks.push(name);
        }
    }
    (!lacks.is_empty()).then(|| lacks.join(" and "))
}

pub fn integration(kind: &str, modules: &[String]) -> Option<String> {
    missing(find(INTEGRATIONS, kind).iter().copied(), modules)
}

pub fn action(kind: &str, modules: &[String]) -> Option<String> {
    missing(find(ACTIONS, kind).iter().copied(), modules)
}

/// What a whole playbook lacks: its conditions, its action, and every step of a multi-step one. One
/// missing module stops all of it, so a block never runs without the check the admin put before it.
pub fn playbook(action_type: &str, action_config: &str, cond_field: &str, modules: &[String]) -> Option<String> {
    let mut needs: Vec<&'static str> = find(CONDITIONS, cond_field).to_vec();
    let mut step = |action: &str, config: &Value| {
        needs.extend(find(ACTIONS, action));
        // a switch or cloud the playbook names ("isolate with")
        needs.extend(find(INTEGRATIONS, config["enforcement"].as_str().unwrap_or("")));
    };
    if action_type == flow::ACTION {
        let f = flow::parse(action_config);
        f.steps.iter().for_each(|s| step(&s.action, &s.config));
        let when = f.steps.iter().filter_map(|s| s.when.as_ref()).flat_map(|w| &w.conditions);
        needs.extend(f.conditions.iter().chain(when).flat_map(|c| find(CONDITIONS, &c.field)));
    } else {
        step(action_type, &serde_json::from_str(action_config).unwrap_or_default());
    }
    missing(needs, modules)
}

pub fn of(pb: &SoarNativePlaybook, modules: &[String]) -> Option<String> {
    playbook(&pb.action_type, &pb.action_config, &pb.cond_field, modules)
}

/// Why a server refuses a tool: "This playbook needs EDR, which is not part of the licence".
pub fn refusal(what: &str, lacks: &str) -> String {
    format!("{what} needs {lacks}, which is not part of the licence")
}

/// `GET /api/soar/tools`: the tools this client may not use, each with what it lacks.
pub fn locked(modules: &[String]) -> Value {
    let of = |table: &[(&'static str, Needs)]| -> BTreeMap<&'static str, String> {
        table.iter().filter_map(|(k, n)| Some((*k, missing(n.iter().copied(), modules)?))).collect()
    };
    json!({ "integrations": of(INTEGRATIONS), "actions": of(ACTIONS), "conditions": of(CONDITIONS) })
}

/// The ready-made flows this client can run.
pub fn templates(modules: &[String]) -> Value {
    let all = flow::templates().as_array().cloned().unwrap_or_default();
    all.into_iter().filter(|t| playbook(flow::ACTION, t["action_config"].as_str().unwrap_or(""), "", modules).is_none()).collect()
}

/// Playbooks as the list shows them: each with `needs`, "" when it can run.
pub fn with_needs(list: Vec<SoarNativePlaybook>, modules: &[String]) -> Vec<Value> {
    list.into_iter()
        .map(|pb| {
            let needs = of(&pb, modules).unwrap_or_default();
            let mut v = json!(pb);
            v["needs"] = json!(needs);
            v
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// The table "SOAR contents per module" of specs/provigil-modules-and-roles.md.
    #[test]
    fn each_module_opens_its_own_tools_only() {
        let open = |module: &str| {
            let l = locked(&m(&["soar", module]));
            let free = |part: &str, table: &[(&'static str, Needs)]| table.iter().map(|(k, _)| *k).filter(|k| l[part][k].is_null()).collect::<Vec<_>>().join(" ");
            (free("integrations", INTEGRATIONS), free("actions", ACTIONS), free("conditions", CONDITIONS))
        };
        let perimeter = "pfsense fortinet panos opnsense rest aws_sg azure_nsg gcp_vpc";
        let row = |i: &str, a: &str, c: &str| (i.to_string(), a.to_string(), c.to_string());
        assert_eq!(open("soar"), row("", "", ""), "SOAR alone: cases, tickets, notifications");
        assert_eq!(open("ndr"), row(&format!("{perimeter} unifi cisco aruba snmp cisco_ise clearpass"), "block_ip isolate_host collect_evidence nac_quarantine switch_port_shutdown", ""));
        assert_eq!(open("siem"), row(perimeter, "block_ip entra_disable_user entra_revoke_sessions quarantine_email", "rule_level rule_id rule_group location"));
        assert_eq!(open("edr"), row(&format!("{perimeter} defender_endpoint crowdstrike sentinelone"), "block_ip isolate_host edr_isolate", "rule_level rule_id rule_group agent_name"));
        assert_eq!(open("threat_intel"), row("virustotal maltiverse", "virustotal maltiverse", "threat_intel"));
        assert_eq!(open("ueba"), row("", "entra_disable_user entra_revoke_sessions", ""));
        let every = m(&["ndr", "siem", "edr", "threat_intel", "ueba", "soar"]);
        assert_eq!(locked(&every), json!({ "integrations": {}, "actions": {}, "conditions": {} }));
        assert_eq!(locked(&[]), locked(&m(&["soar"])), "an empty list opens no module's tools");
    }

    #[test]
    fn a_playbook_needs_what_its_parts_need() {
        let ndr = m(&["ndr", "soar"]);
        assert_eq!(playbook("slack", "{}", "score", &ndr), None);
        assert_eq!(playbook("edr_isolate", "{}", "score", &ndr).as_deref(), Some("EDR"));
        assert_eq!(playbook("slack", "{}", "rule_level", &ndr).as_deref(), Some("SIEM or EDR"));
        assert_eq!(playbook("ad_disable_user", "{}", "score", &ndr).as_deref(), Some("SIEM or UEBA and EDR"));
        assert_eq!(playbook("isolate_host", r#"{"enforcement":"unifi"}"#, "score", &m(&["edr", "soar"])).as_deref(), Some("NDR"), "EDR isolates with the agent or the cloud");
        assert_eq!(playbook("isolate_host", r#"{"enforcement":"aws_sg"}"#, "score", &m(&["edr", "soar"])), None);
        // any step, any step condition and any trigger of a flow counts, also after the first
        let flow = |v: Value| playbook(flow::ACTION, &v.to_string(), "", &ndr);
        assert_eq!(flow(json!({"steps": [{"action": "create_case"}, {"action": "block_ip"}]})), None);
        assert_eq!(flow(json!({"steps": [{"action": "create_case"}, {"action": "edr_isolate"}]})).as_deref(), Some("EDR"));
        assert_eq!(flow(json!({"steps": [{"action": "slack", "when": {"conditions": [{"field": "agent_name", "op": "==", "value": "x"}]}}]})).as_deref(), Some("EDR"));
        assert_eq!(flow(json!({"conditions": [{"field": "threat_intel", "op": "==", "value": "true"}], "steps": [{"action": "slack"}]})).as_deref(), Some("Threat Intelligence"));
    }

    #[test]
    fn ready_made_flows_follow_the_modules() {
        let keys = |mods: &[&str]| templates(&m(mods)).as_array().unwrap().iter().map(|t| t["key"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(keys(&["ndr", "soar"]), ["ransomware", "phishing", "exfiltration"], "the others look up on VirusTotal");
        assert_eq!(keys(&["ndr", "soar", "threat_intel"]).len(), 5);
        assert!(keys(&["edr", "soar"]).is_empty());
    }
}
