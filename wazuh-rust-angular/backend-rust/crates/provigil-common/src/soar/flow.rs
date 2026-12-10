//! Multi-step playbooks (specs/soar-multi-step.md).
//!
//! A playbook whose `action_type` is `multi_step` keeps its flow in `action_config`:
//!
//! ```json
//! { "match": "all",                       // or "any": how the conditions combine
//!   "conditions": [{"field": "severity", "op": "==", "value": "HIGH"}],
//!   "steps": [
//!     {"action": "virustotal", "config": {}},
//!     {"action": "block_ip", "config": {"duration_hours": 24},
//!      "when": {"step": 1, "result": "malicious"}},
//!     {"action": "email", "config": {"to": "soc@example.com"},
//!      "when": {"step": 2, "result": "failed"}},
//!     {"action": "create_case", "config": {}, "on_failure": "stop"}
//!   ] }
//! ```
//!
//! The playbook's own `cond_field / cond_op / cond_value` (when set) is one more condition. Steps
//! run in order; each is recorded as its own run ("<playbook> › 2. block_ip"). A step runs only
//! when its `when` holds: an earlier step's result (`success`, `failed`, `skipped`, `malicious`,
//! `clean`, `any`) and the alert conditions it lists. A failed step with `"on_failure": "stop"`
//! ends the flow; by default the flow goes on, so a later step can handle the failure.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{SoarContext, SoarNativePlaybook};

pub const ACTION: &str = "multi_step";
pub const MAX_STEPS: usize = 20;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Cond {
    pub field: String,
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct When {
    /// 1-based number of an earlier step
    #[serde(default)]
    pub step: Option<usize>,
    /// success | failed | skipped | malicious | clean | any
    #[serde(default)]
    pub result: Option<String>,
    /// alert conditions, all must hold
    #[serde(default)]
    pub conditions: Vec<Cond>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Step {
    pub action: String,
    #[serde(default)]
    pub config: Value,
    #[serde(default)]
    pub when: Option<When>,
    /// "stop" ends the flow when this step fails; anything else goes on
    #[serde(default)]
    pub on_failure: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Flow {
    /// "any": one condition is enough; otherwise all must hold
    #[serde(default, rename = "match")]
    pub mode: String,
    #[serde(default)]
    pub conditions: Vec<Cond>,
    #[serde(default)]
    pub steps: Vec<Step>,
}

pub fn parse(action_config: &str) -> Flow {
    serde_json::from_str(action_config).unwrap_or_default()
}

fn holds(c: &Cond, ctx: &SoarContext) -> bool {
    super::conditions::evaluate_one(&c.field, &c.op, &c.value, ctx)
}

/// Whether a multi-step playbook fires on this alert. No condition at all never fires: a flow
/// that blocks or isolates must not run on every alert.
pub fn matches(pb: &SoarNativePlaybook, ctx: &SoarContext) -> bool {
    let flow = parse(&pb.action_config);
    let mut conds = flow.conditions.clone();
    if !pb.cond_field.trim().is_empty() {
        conds.insert(0, Cond { field: pb.cond_field.clone(), op: pb.cond_op.clone(), value: pb.cond_value.clone() });
    }
    if conds.is_empty() {
        return false;
    }
    if flow.mode == "any" { conds.iter().any(|c| holds(c, ctx)) } else { conds.iter().all(|c| holds(c, ctx)) }
}

/// What a step's (status, detail) says. A reputation lookup reports `verdict=malicious` (network)
/// or `"malicious":1` (SIEM file hash).
pub fn says_malicious(detail: &str) -> bool {
    detail.contains("verdict=malicious") || detail.replace(' ', "").contains("\"malicious\":1")
}

fn result_is(want: &str, status: &str, detail: &str) -> bool {
    match want {
        "any" | "" => true,
        "success" => status == "success",
        "failed" => status == "failed",
        "skipped" => status == "skipped",
        "malicious" => status == "success" && says_malicious(detail),
        "clean" => status == "success" && !says_malicious(detail),
        _ => false,
    }
}

/// Whether step `i` (0-based) runs, given the results of the steps before it. `Err` says why not.
pub fn should_run(step: &Step, i: usize, results: &[(String, String)], ctx: &SoarContext) -> Result<(), String> {
    let Some(w) = &step.when else { return Ok(()) };
    if let Some(n) = w.step {
        let want = w.result.as_deref().unwrap_or("success");
        match (n >= 1 && n <= i).then(|| &results[n - 1]) {
            Some((s, d)) if result_is(want, s, d) => {}
            Some((s, _)) => return Err(format!("step {n} was {} (needs {want})", if s == "success" && says_malicious(&results[n - 1].1) { "malicious" } else { s })),
            None => return Err(format!("step {n} has not run")),
        }
    }
    if let Some(c) = w.conditions.iter().find(|c| !holds(c, ctx)) {
        return Err(format!("{} {} {} does not hold", c.field, c.op, c.value));
    }
    Ok(())
}

/// The playbook one step runs as: the flow's name, tenant and id (`<id>#<step>`, so an approval
/// can find the step again), the step's action and config.
pub fn step_playbook(pb: &SoarNativePlaybook, i: usize, step: &Step) -> SoarNativePlaybook {
    SoarNativePlaybook {
        id: format!("{}#{}", pb.id, i + 1),
        name: format!("{} › {}. {}", pb.name, i + 1, step.action),
        action_type: step.action.clone(),
        action_config: if step.config.is_null() { "{}".into() } else { step.config.to_string() },
        ..pb.clone()
    }
}

/// The step a `<playbook id>#<n>` id names, from the flow playbooks.
pub fn find_step(playbooks: &[SoarNativePlaybook], id: &str) -> Option<SoarNativePlaybook> {
    let (pid, n) = id.rsplit_once('#')?;
    let n: usize = n.parse().ok()?;
    let pb = playbooks.iter().find(|p| p.id == pid && p.action_type == ACTION)?;
    let step = parse(&pb.action_config).steps.get(n.checked_sub(1)?)?.clone();
    Some(step_playbook(pb, n - 1, &step))
}

/// Checks a flow before it is saved: steps, their order, no flow inside a flow.
pub fn validate(action_config: &str) -> Result<Flow, String> {
    let flow: Flow = serde_json::from_str(action_config).map_err(|e| format!("the flow is not valid: {e}"))?;
    if flow.steps.is_empty() {
        return Err("a multi-step playbook needs at least one step".into());
    }
    if flow.steps.len() > MAX_STEPS {
        return Err(format!("at most {MAX_STEPS} steps"));
    }
    if !matches!(flow.mode.as_str(), "" | "all" | "any") {
        return Err("match must be all or any".into());
    }
    for (i, s) in flow.steps.iter().enumerate() {
        if s.action.trim().is_empty() || s.action == ACTION {
            return Err(format!("step {}: choose an action", i + 1));
        }
        if let Some(n) = s.when.as_ref().and_then(|w| w.step) {
            if n < 1 || n > i {
                return Err(format!("step {}: can only depend on an earlier step", i + 1));
            }
        }
        if let Some(r) = s.when.as_ref().and_then(|w| w.result.as_deref()) {
            if !matches!(r, "any" | "success" | "failed" | "skipped" | "malicious" | "clean") {
                return Err(format!("step {}: unknown result {r}", i + 1));
            }
        }
    }
    Ok(flow)
}

/// The webhook URLs of a flow's steps (each is checked like a single playbook's).
pub fn webhook_urls(flow: &Flow) -> Vec<String> {
    flow.steps.iter().filter_map(|s| s.config["webhook_url"].as_str().filter(|u| !u.is_empty()).map(String::from)).collect()
}

/// Ready-made flows for common network incidents; a click fills the editor, the admin checks the
/// integrations and saves. Nothing is created on its own.
pub fn templates() -> Value {
    let flow = |mode: &str, conds: Value, steps: Value| json!({ "match": mode, "conditions": conds, "steps": steps }).to_string();
    let c = |f: &str, o: &str, v: &str| json!({ "field": f, "op": o, "value": v });
    json!([
        {
            "key": "ransomware", "name": "Ransomware: contain and open a case",
            "description": "Ransomware activity (SMB mass changes, known ransomware traffic): collect evidence, block the external peer, open a case and page on-call.",
            "action_config": flow("any", json!([c("sigma_tag", "contains", "ransom")]), json!([
                {"action": "collect_evidence", "config": {}},
                {"action": "block_ip", "config": {"duration_hours": 72}},
                {"action": "create_case", "config": {}},
                {"action": "pagerduty", "config": {}, "when": {"result": "any", "conditions": [c("severity", "==", "CRITICAL")]}},
            ])),
        },
        {
            "key": "brute_force", "name": "Brute force: check, then block",
            "description": "Repeated failed logins from outside: check the source on VirusTotal, block it when malicious, otherwise open a case for review.",
            "action_config": flow("any", json!([c("sigma_tag", "contains", "brute"), c("sigma_tag", "contains", "credential-stuffing")]), json!([
                {"action": "virustotal", "config": {}},
                {"action": "block_ip", "config": {"duration_hours": 24}, "when": {"step": 1, "result": "malicious"}},
                {"action": "create_case", "config": {}, "when": {"step": 1, "result": "clean"}},
                {"action": "slack", "config": {"webhook_url": ""}, "when": {"step": 2, "result": "failed"}},
            ])),
        },
        {
            "key": "phishing", "name": "Phishing: evidence, case and ticket",
            "description": "Phishing seen on the wire (SMTP, malicious link): collect evidence, open a case and a ticket.",
            "action_config": flow("any", json!([c("sigma_tag", "contains", "phish")]), json!([
                {"action": "collect_evidence", "config": {}},
                {"action": "create_case", "config": {}},
                {"action": "jira", "config": {}, "on_failure": "continue"},
                {"action": "email", "config": {}, "when": {"step": 3, "result": "failed"}},
            ])),
        },
        {
            "key": "c2", "name": "Command and control: confirm and cut off",
            "description": "Beaconing or C2 traffic: check the destination on VirusTotal; when it is malicious block it and open a case, otherwise collect evidence.",
            "action_config": flow("any", json!([c("sigma_tag", "contains", "c2"), c("sigma_tag", "contains", "beacon")]), json!([
                {"action": "virustotal", "config": {}},
                {"action": "block_ip", "config": {"duration_hours": 72}, "when": {"step": 1, "result": "malicious"}},
                {"action": "create_case", "config": {}, "when": {"step": 1, "result": "malicious"}},
                {"action": "collect_evidence", "config": {}, "when": {"step": 1, "result": "clean"}},
            ])),
        },
        {
            "key": "exfiltration", "name": "Data exfiltration: evidence first",
            "description": "Large uploads or exfiltration to an outside address: collect evidence, open a case, block the destination, notify the team.",
            "action_config": flow("any", json!([c("sigma_tag", "contains", "exfil")]), json!([
                {"action": "collect_evidence", "config": {}},
                {"action": "create_case", "config": {}},
                {"action": "block_ip", "config": {"duration_hours": 24}, "when": {"result": "any", "conditions": [c("score", ">=", "80")]}},
                {"action": "teams", "config": {"webhook_url": ""}},
            ])),
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb(cfg: &str) -> SoarNativePlaybook {
        SoarNativePlaybook {
            id: "p1".into(), name: "Flow".into(), description: "".into(), enabled: 1,
            cond_field: "".into(), cond_op: "".into(), cond_value: "".into(),
            action_type: ACTION.into(), action_config: cfg.into(),
            run_count: 0, last_run: None, created_at: "".into(), updated_at: "".into(), tenant_id: "t".into(),
        }
    }
    fn r(s: &str, d: &str) -> (String, String) { (s.into(), d.into()) }

    #[test]
    fn conditions_combine_all_or_any_and_none_never_fires() {
        let ctx = SoarContext { score: 85.0, severity: "HIGH".into(), tags: vec!["c2-beacon".into()], ..Default::default() };
        let all = r#"{"conditions":[{"field":"score","op":">=","value":"80"},{"field":"severity","op":"==","value":"CRITICAL"}],"steps":[]}"#;
        assert!(!matches(&pb(all), &ctx));
        assert!(matches(&pb(&all.replace("{\"conditions\"", "{\"match\":\"any\",\"conditions\"")), &ctx));
        assert!(!matches(&pb(r#"{"steps":[]}"#), &ctx), "no condition");
        let mut with_main = pb(r#"{"conditions":[{"field":"sigma_tag","op":"contains","value":"c2"}]}"#);
        with_main.cond_field = "score".into();
        with_main.cond_op = ">".into();
        with_main.cond_value = "90".into();
        assert!(!matches(&with_main, &ctx), "the playbook's own condition counts too");
        assert!(super::super::conditions::evaluate_condition(&pb(r#"{"conditions":[{"field":"sigma_tag","op":"contains","value":"c2"}]}"#), &ctx));
    }

    #[test]
    fn a_step_follows_an_earlier_result() {
        let ctx = SoarContext { severity: "HIGH".into(), ..Default::default() };
        let step = |w: &str| Step { action: "block_ip".into(), when: Some(serde_json::from_str(w).unwrap()), ..Default::default() };
        let vt_bad = r("success", "verdict=malicious; 7 of 94 engines flag 8.8.4.4");
        let vt_ok = r("success", "verdict=clean; 0 of 94 engines flag 8.8.4.4");
        let malicious = step(r#"{"step":1,"result":"malicious"}"#);
        assert!(should_run(&malicious, 1, &[vt_bad.clone()], &ctx).is_ok());
        assert_eq!(should_run(&malicious, 1, &[vt_ok.clone()], &ctx).unwrap_err(), "step 1 was success (needs malicious)");
        assert!(should_run(&step(r#"{"step":1,"result":"clean"}"#), 1, &[vt_ok], &ctx).is_ok());
        assert!(should_run(&step(r#"{"step":1,"result":"failed"}"#), 1, &[r("failed", "x")], &ctx).is_ok());
        assert!(should_run(&step(r#"{"step":1}"#), 1, &[r("failed", "x")], &ctx).is_err(), "default needs success");
        assert!(should_run(&step(r#"{"step":2}"#), 1, &[vt_bad.clone()], &ctx).is_err(), "not run yet");
        assert!(should_run(&step(r#"{"conditions":[{"field":"severity","op":"==","value":"CRITICAL"}]}"#), 1, &[vt_bad], &ctx).is_err());
        // the SIEM's file-hash lookup reports JSON
        assert!(says_malicious(r#"{"virustotal":{"found":1,"malicious":1}}"#));
    }

    #[test]
    fn validation_and_step_ids() {
        assert!(validate(r#"{"steps":[]}"#).is_err());
        assert!(validate(r#"{"steps":[{"action":"multi_step"}]}"#).is_err(), "no flow in a flow");
        assert!(validate(r#"{"steps":[{"action":"slack","when":{"step":1}}]}"#).is_err(), "only earlier steps");
        assert!(validate(r#"{"steps":[{"action":"virustotal"},{"action":"block_ip","when":{"step":1,"result":"malicious"}}]}"#).is_ok());
        for t in templates().as_array().unwrap() {
            validate(t["action_config"].as_str().unwrap()).unwrap_or_else(|e| panic!("{}: {e}", t["key"]));
        }
        let flow = pb(r#"{"steps":[{"action":"virustotal"},{"action":"block_ip","config":{"duration_hours":4}}]}"#);
        let s = find_step(&[flow], "p1#2").unwrap();
        assert_eq!((s.id.as_str(), s.action_type.as_str(), s.action_config.as_str()), ("p1#2", "block_ip", r#"{"duration_hours":4}"#));
        assert_eq!(s.name, "Flow › 2. block_ip");
    }
}

#[cfg(test)]
mod run_tests {
    use super::*;
    use crate::soar::{ActiveBlock, FlowGroup, SoarPlaybookRun, SoarStore};
    use std::sync::Mutex;

    /// Keeps the runs; creates cases; holds `block_ip` back for approval.
    #[derive(Default)]
    struct Mem(Mutex<Vec<(String, String, String)>>);

    #[async_trait::async_trait]
    impl SoarStore for Mem {
        async fn soar_get_integrations(&self, _: &str) -> Vec<Value> { vec![] }
        async fn soar_find_open_case(&self, _: &str, _: &str, _: &FlowGroup, _: &str) -> Option<(String, String, String, String)> { None }
        async fn soar_add_comment(&self, _: &str, _: &str, _: &str, _: &str) {}
        async fn soar_escalate_case(&self, _: &str, _: &str, _: &str, _: &str) {}
        async fn soar_next_case_number(&self, _: &str) -> String { "CASE-1".into() }
        async fn soar_create_case(&self, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str, _: &[String], _: &str) -> anyhow::Result<()> { Ok(()) }
        async fn soar_get_pcap_sessions(&self, _: &str, _: &str, _: usize) -> Vec<Value> { vec![] }
        async fn soar_save_evidence_bundle(&self, _: &str, _: &str, _: &[u8], _: &str, _: &str, _: &str) -> anyhow::Result<String> { Ok(String::new()) }
        async fn soar_get_events(&self, _: &str, _: &str) -> Value { json!([]) }
        async fn soar_insert_block(&self, _: &ActiveBlock) -> anyhow::Result<()> { Ok(()) }
        async fn soar_insert_run(&self, r: &SoarPlaybookRun) -> anyhow::Result<()> {
            self.0.lock().unwrap().push((r.playbook_name.clone(), r.status.clone(), r.detail.clone()));
            Ok(())
        }
        async fn soar_gate_step(&self, step: &SoarNativePlaybook, _: &SoarContext) -> Result<(), (String, String)> {
            if step.action_type == "block_ip" { Err(("pending_approval".into(), "waits for an admin".into())) } else { Ok(()) }
        }
    }

    fn flow(steps: Value) -> SoarNativePlaybook {
        SoarNativePlaybook {
            id: "p1".into(), name: "F".into(), description: "".into(), enabled: 1,
            cond_field: "score".into(), cond_op: ">".into(), cond_value: "0".into(),
            action_type: ACTION.into(), action_config: json!({ "steps": steps }).to_string(),
            run_count: 0, last_run: None, created_at: "".into(), updated_at: "".into(), tenant_id: "t".into(),
        }
    }

    #[tokio::test]
    async fn steps_run_in_order_branch_and_stop() {
        let ctx = SoarContext { src_ip: "10.0.0.5".into(), dst_ip: "10.0.0.9".into(), severity: "HIGH".into(), ..Default::default() };
        let m = Mem::default();
        let pb = flow(json!([
            {"action": "create_case"},
            {"action": "block_ip", "when": {"step": 1}},
            {"action": "create_case", "when": {"step": 2, "result": "success"}},
            {"action": "no_such_action", "on_failure": "stop"},
            {"action": "create_case"},
        ]));
        let (status, summary) = crate::soar::actions::execute_action(&m, &pb, &ctx).await;
        assert_eq!(status, "failed");
        assert_eq!(summary, "4 of 5 steps run: 1 succeeded, 1 failed, 1 skipped (stopped after a failed step)");
        let runs = m.0.lock().unwrap().clone();
        let names: Vec<(&str, &str)> = runs.iter().map(|(n, s, _)| (n.as_str(), s.as_str())).collect();
        assert_eq!(names, [
            ("F › 1. create_case", "success"),
            ("F › 2. block_ip", "pending_approval"),
            ("F › 3. create_case", "skipped"),
            ("F › 4. no_such_action", "failed"),
            ("F", "failed"),
        ]);
        assert_eq!(runs[2].2, "not run: step 2 was pending_approval (needs success)");
    }
}
