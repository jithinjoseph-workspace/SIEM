//! A block or isolation sent to a PC counts only when its agent says it is in place. The agent's
//! response programs write what they did to active-responses.log, whose lines come back here
//! (`provigil_manager::on_agent_ar_lines`). Until then a block is `Sent` (Active Response page) and
//! `pending` (SOAR page); an agent that does not answer leaves it `unconfirmed`, never active.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use serde_json::Value;

/// An active-response record before the agent confirmed it.
pub const SENT: &str = "Sent";
pub const ACTIVE: &str = "Active";
pub const FAILED: &str = "Failed";
pub const NOT_CONFIRMED: &str = "Not confirmed";

/// Length of the "2026/12/14 10:00:00 " each line starts with.
const STAMP: usize = 20;

#[derive(Debug, PartialEq)]
pub enum Done {
    Block { ip: String, error: Option<String> },
    Isolation { id: String, error: Option<String> },
    Kill(Killed),
}

/// The answer of `kill-process`: status `success`, `gone` (nothing was running any more) or `failed`.
#[derive(Clone, Debug, PartialEq)]
pub struct Killed {
    pub id: String,
    pub status: String,
    pub message: String,
}

type Waiting = HashMap<(String, String), tokio::sync::oneshot::Sender<Killed>>;
static KILLS: LazyLock<Mutex<Waiting>> = LazyLock::new(Default::default);

/// The agent's answer to kill request `id`; register before the request is sent.
pub fn expect_kill(agent: &str, id: &str) -> tokio::sync::oneshot::Receiver<Killed> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut kills = KILLS.lock().unwrap();
    kills.retain(|_, w| !w.is_closed());
    kills.insert((agent.to_string(), id.to_string()), tx);
    rx
}

/// A block program that started and has not ended yet.
#[derive(Default)]
pub struct Run {
    ip: String,
    firewall_off: u8,
}

/// The blocks and isolations these lines say were done or failed. `open` keeps, per agent and
/// program, a run whose lines arrive in more than one batch.
pub fn read(open: &mut HashMap<(String, String), Run>, agent: &str, lines: &[String]) -> Vec<Done> {
    let mut out = Vec::new();
    for line in lines {
        let Some((program, message)) = line.get(STAMP..).and_then(|l| l.split_once(": ")) else { continue };
        let name = program.rsplit(['/', '\\']).next().unwrap_or("").trim_end_matches(".exe").to_string();
        let message = message.trim();
        if name == "isolate-host" {
            let Ok(v) = serde_json::from_str::<Value>(message) else { continue };
            if let (Some(id), Some(status)) = (v["id"].as_str(), v["status"].as_str()) {
                let error = (status != "success").then(|| v["message"].as_str().unwrap_or("failed").to_string());
                out.push(Done::Isolation { id: id.into(), error });
            }
            continue;
        }
        if name == "kill-process" {
            let Ok(v) = serde_json::from_str::<Value>(message) else { continue };
            if let (Some(id), Some(status)) = (v["id"].as_str(), v["status"].as_str()) {
                out.push(Done::Kill(Killed { id: id.into(), status: status.into(), message: v["message"].as_str().unwrap_or("").into() }));
            }
            continue;
        }
        if !matches!(name.as_str(), "netsh" | "route-null" | "firewall-drop") {
            continue;
        }
        let key = (agent.to_string(), name);
        if message.starts_with('{') {
            let v: Value = serde_json::from_str(message).unwrap_or_default();
            match v["command"].as_str() {
                Some("add") => {
                    let ip = v["parameters"]["alert"]["data"]["srcip"].as_str().unwrap_or("").to_string();
                    open.insert(key, Run { ip, firewall_off: 0 });
                }
                Some("delete") => {
                    open.remove(&key);
                }
                _ => {}
            }
            continue;
        }
        let Some(run) = open.get_mut(&key) else { continue };
        let error = if message.starts_with("Warning: the Windows firewall") {
            run.firewall_off += 1;
            continue;
        } else if ["Unable", "Cannot", "Invalid", "route-null blocks"].iter().any(|p| message.starts_with(p)) {
            Some(message.to_string())
        } else if message == "Ended" {
            (run.firewall_off >= 3).then(|| "the Windows firewall is off on this computer, so the rule has no effect".to_string())
        } else if message == "Aborted" {
            // the agent runs this same block already
            None
        } else {
            continue;
        };
        let ip = std::mem::take(&mut run.ip);
        open.remove(&key);
        if !ip.is_empty() {
            out.push(Done::Block { ip, error });
        }
    }
    out
}

/// What the agent's lines confirm, written to the records.
pub async fn on_lines(state: &crate::AppState, agent: &str, lines: &[String]) {
    static OPEN: LazyLock<Mutex<HashMap<(String, String), Run>>> = LazyLock::new(Default::default);
    let done = read(&mut OPEN.lock().unwrap(), agent, lines);
    for d in done {
        if let Done::Kill(k) = d {
            if let Some(w) = KILLS.lock().unwrap().remove(&(agent.to_string(), k.id.clone())) {
                let _ = w.send(k);
            }
            continue;
        }
        if let Done::Block { ip, error } = &d {
            let changed: Vec<_> = {
                let mut list = state.active_responses.write().unwrap();
                let waiting = |r: &&mut crate::ActiveResponseRecord| {
                    matches!(r.status.as_str(), SENT | NOT_CONFIRMED) && r.target_ip == *ip && crate::provigil_manager::agent_key(&r.agent_id) == agent
                };
                list.iter_mut()
                    .filter(waiting)
                    .map(|r| {
                        r.status = if error.is_none() { ACTIVE } else { FAILED }.into();
                        if let Some(e) = error {
                            r.reason = format!("{} (not blocked: {e})", r.reason);
                        }
                        r.clone()
                    })
                    .collect()
            };
            for r in &changed {
                crate::persist::save_active_response(state, r).await;
            }
        }
        crate::response::confirmed(state, agent, &d).await;
    }
}

/// Records the agent never answered for, `secs` after they were sent.
pub async fn give_up(state: &crate::AppState, secs: i64) {
    let late: Vec<_> = {
        let mut list = state.active_responses.write().unwrap();
        let now = chrono::Utc::now();
        list.iter_mut()
            .filter(|r| r.status == SENT && (now - r.triggered_at).num_seconds() > secs)
            .map(|r| {
                r.status = NOT_CONFIRMED.into();
                r.clone()
            })
            .collect()
    };
    for r in &late {
        crate::persist::save_active_response(state, r).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADD: &str = r#"{"version":1,"command":"add","parameters":{"alert":{"data":{"srcip":"203.0.113.9"}}}}"#;

    fn lines(program: &str, messages: &[&str]) -> Vec<String> {
        messages.iter().map(|m| format!("2026/12/14 10:00:00 {program}: {m}")).collect()
    }

    #[test]
    fn a_block_counts_when_its_program_ended_without_an_error() {
        let mut open = HashMap::new();
        let netsh = r"active-response\bin\netsh.exe";
        let ok = |error: Option<&str>| vec![Done::Block { ip: "203.0.113.9".into(), error: error.map(String::from) }];
        // in two batches
        assert!(read(&mut open, "001", &lines(netsh, &["Starting", ADD])).is_empty());
        assert!(read(&mut open, "002", &lines(netsh, &["Ended"])).is_empty(), "another computer's");
        assert_eq!(read(&mut open, "001", &lines(netsh, &[r#"{"version":1,"command":"continue","parameters":{}}"#, "Ended"])), ok(None));

        let e = "Unable to run netsh to add the dir=in rule";
        assert_eq!(read(&mut open, "001", &lines(netsh, &["Starting", ADD, e, "Ended"])), ok(Some(e)), "one result, the failure");
        let off = "Warning: the Windows firewall Public profile is off; the block has no effect there";
        assert_eq!(read(&mut open, "001", &lines(netsh, &[ADD, off, "Ended"])), ok(None), "one profile off: the others block");
        assert!(matches!(&read(&mut open, "001", &lines(netsh, &[ADD, off, off, off, "Ended"]))[0], Done::Block { error: Some(_), .. }));
        assert_eq!(read(&mut open, "001", &lines("active-response/bin/firewall-drop", &["Starting", ADD, "Aborted"])), ok(None), "already in place");
        assert!(read(&mut open, "001", &lines(netsh, &["Starting", &ADD.replace("add", "delete"), "Ended"])).is_empty(), "the end of a block is not a block");
        assert!(read(&mut open, "001", &["short".into(), "é".repeat(30)]).is_empty());
    }

    #[test]
    fn a_kill_answers_with_its_id() {
        let got = read(&mut HashMap::new(), "001", &lines(r"active-response\bin\kill-process.exe", &[
            "Starting",
            r#"{"version":1,"command":"add","parameters":{"extra_args":["pid=7","id=k1"]}}"#,
            r#"{"message":"a.exe (7) had already closed","id":"k1","killed":[],"status":"gone","script":"kill-process"}"#,
            r#"{"message":"Process 9 killed","status":"success","script":"kill-process"}"#,
        ]));
        assert_eq!(got, vec![Done::Kill(Killed { id: "k1".into(), status: "gone".into(), message: "a.exe (7) had already closed".into() })], "an older agent's line has no id");
    }

    #[test]
    fn an_isolation_answers_with_its_id() {
        let got = read(&mut HashMap::new(), "001", &lines(r"active-response\bin\isolate-host.exe", &[
            "Starting",
            r#"{"message":"Host isolated; only 10.0.0.1 reachable","id":"a1","status":"success","script":"isolate-host"}"#,
            r#"{"message":"No manager address","id":"a2","status":"failed","script":"isolate-host"}"#,
        ]));
        assert_eq!(got, vec![Done::Isolation { id: "a1".into(), error: None }, Done::Isolation { id: "a2".into(), error: Some("No manager address".into()) }]);
    }
}
