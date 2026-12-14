//! This engine's responses. The sensor is its own tool: it cuts a TCP connection (reset) and takes a
//! device off the network (ARP). Guardrails, approvals, firewalls, switches and PC agents are
//! siem-api's, asked through provigil-common soar/handoff.rs; siem-api asks back to run a held
//! playbook action once an admin approved it.

use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use provigil_common::modules::{client_has, SOAR};
use provigil_common::soar::handoff::{self, Answer, Ask, TO_NDR, TO_SIEM};
use provigil_common::soar::{actions, contain, flow, is_public, DeviceIsolation, SoarContext, SoarNativePlaybook};
use serde_json::{json, Value};

use crate::api::{add_agent_auth, agent_url, AppState};
use crate::storage::clickhouse::ClickhouseStorage;

static VALKEY: OnceLock<redis::aio::MultiplexedConnection> = OnceLock::new();

/// Answers siem-api's requests; on every engine (a request is taken by one).
pub fn spawn(state: AppState) {
    let _ = VALKEY.set(state.redis_mux.clone());
    tokio::spawn(async move {
        let mut c = state.redis_mux.clone();
        loop {
            let question = handoff::next(&mut c, TO_NDR).await.unwrap_or_else(|e| {
                tracing::debug!("Approved actions not read: {e}");
                None
            });
            let Some((id, q)) = question else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            let (state, mut c) = (state.clone(), c.clone());
            tokio::spawn(async move {
                let a = match q {
                    Ask::RunApproved { tenant, playbook_id, hit } => run_approved(&state, &tenant, &playbook_id, hit).await,
                    _ => failed("only the SIEM server does this"),
                };
                handoff::reply(&mut c, TO_NDR, &id, &a).await;
            });
        }
    });
}

fn failed(why: impl Into<String>) -> Answer {
    Err(("failed".into(), why.into()))
}

pub async fn ask(question: &Ask) -> Answer {
    match VALKEY.get() {
        Some(c) => handoff::ask(&mut c.clone(), TO_SIEM, question).await,
        None => failed("Nothing was done: the engine is still starting"),
    }
}

async fn run_approved(state: &AppState, tenant: &str, playbook_id: &str, mut hit: SoarContext) -> Answer {
    hit.modules = crate::api::get_effective_features(state, tenant).await;
    if !client_has(&hit.modules, SOAR) {
        return failed("SOAR is not part of this organisation's licence; nothing was run");
    }
    let all = state.ch_storage.get_native_playbooks(tenant).await.unwrap_or_default();
    // one step of a multi-step playbook is `<playbook id>#<step>`
    let Some(pb) = all.iter().find(|p| p.id == playbook_id).cloned().or_else(|| flow::find_step(&all, playbook_id)) else {
        return failed("The playbook was deleted; nothing was run");
    };
    let (status, detail) = actions::execute_action(state.ch_storage.as_ref(), &pb, &hit).await;
    if status == "success" { Ok(detail) } else { Err((status, detail)) }
}

fn config(pb: &SoarNativePlaybook) -> Value {
    serde_json::from_str(&pb.action_config).unwrap_or_default()
}

/// Whether the guardrails decide before this action runs: it stops traffic, or its admin wants
/// to be asked.
fn guarded(pb: &SoarNativePlaybook) -> bool {
    matches!(pb.action_type.as_str(), "block_ip" | "isolate_host")
        || contain::ACTIONS.contains(&pb.action_type.as_str())
        || config(pb)["require_approval"] == json!(true)
}

/// Whether the playbook may wait for another server: it must not hold up detection.
pub fn slow(pb: &SoarNativePlaybook) -> bool {
    guarded(pb) || pb.action_type == flow::ACTION
}

/// Ok: run it now. Err((run status, detail)): held for an admin, or refused.
pub async fn gate(pb: &SoarNativePlaybook, hit: &SoarContext) -> Result<(), (String, String)> {
    if !guarded(pb) {
        return Ok(());
    }
    ask(&Ask::Gate { playbook: pb.clone(), hit: hit.clone() }).await.map(|_| ())
}

/// `block_ip` and `isolate_host` on a network detection; None for every other action.
pub async fn run(store: &ClickhouseStorage, pb: &SoarNativePlaybook, config: &Value, hit: &SoarContext) -> Option<(bool, String)> {
    let r = match pb.action_type.as_str() {
        "block_ip" => block(pb, config, hit).await,
        "isolate_host" => isolate(store, pb, config, hit).await,
        _ => return None,
    };
    Some(match r {
        Ok(d) => (true, d),
        Err(e) => (false, e),
    })
}

fn number(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

async fn block(pb: &SoarNativePlaybook, config: &Value, hit: &SoarContext) -> Result<String, String> {
    let how = config["enforcement"].as_str().unwrap_or("both");
    if !hit.src_ip.parse::<IpAddr>().is_ok_and(is_public) {
        return Err(format!("{} is not a public address; it is not blocked", hit.src_ip));
    }
    let (mut done, mut notes) = (false, Vec::new());
    let mut note = |what: &str, r: Result<String, String>| {
        done |= r.is_ok();
        notes.push(format!("{what}: {}", r.unwrap_or_else(|e| e)));
    };
    if how != "firewall" {
        note("sensor", cut_connection(&hit.src_ip, hit.src_port, &hit.dst_ip, hit.dst_port).await);
    }
    if how != "rst" {
        let q = Ask::Block {
            tenant: pb.tenant_id.clone(),
            ip: hit.src_ip.clone(),
            hours: number(&config["duration_hours"]).unwrap_or(24),
            by: format!("soar:{}", pb.name),
            reason: format!("Playbook: {}", pb.name),
        };
        note("firewall", ask(&q).await.map_err(|(_, e)| e));
    }
    let detail = notes.join("; ");
    if done { Ok(detail) } else { Err(detail) }
}

/// A switch, a cloud or our agent on the PC when one is set up; else the sensor.
async fn isolate(store: &ClickhouseStorage, pb: &SoarNativePlaybook, config: &Value, hit: &SoarContext) -> Result<String, String> {
    let ip = contain::target(hit, config).ok_or("no internal host address on this alert to isolate")?;
    let how = config["enforcement"].as_str().filter(|e| !e.is_empty());
    let (by, reason) = (format!("soar:{}", pb.name), format!("Playbook: {}", pb.name));
    let mut before = String::new();
    if how != Some("arp") {
        let q = Ask::Isolate {
            tenant: pb.tenant_id.clone(),
            ip: ip.clone(),
            enforcement: how.map(String::from),
            vlan: number(&config["quarantine_vlan"]).and_then(|v| v.try_into().ok()),
            by: by.clone(),
            reason: reason.clone(),
        };
        match ask(&q).await {
            Ok(d) => return Ok(d),
            Err((_, e)) if how.is_some() => return Err(e),
            Err((_, e)) => before = format!("{e}; "),
        }
    }
    sensor_isolate(store, &pb.tenant_id, &ip, "", &by, &reason)
        .await
        .map(|_| format!("{ip} isolated by the sensor"))
        .map_err(|e| format!("{before}sensor: {e}"))
}

// ── The sensor (ndr/scripts/ndr-agent.py) ────────────────────────────────────
// shortcut: one sensor address (NDR_AGENT_URL), the sensor beside this server; remote sensors only
// take the commands of install-sensor.sh. Send these through their check-in when a client needs it.

async fn sensor(path: &str, body: Value, good: &[&str]) -> Result<Value, String> {
    let req = crate::api::HTTP_CLIENT.post(format!("{}/agent/{path}", agent_url())).json(&body).timeout(Duration::from_secs(15));
    let r = add_agent_auth(req).send().await.map_err(|_| "the sensor did not answer".to_string())?;
    let code = r.status();
    let v: Value = r.json().await.unwrap_or_default();
    if v["status"].as_str().is_some_and(|s| good.contains(&s)) {
        return Ok(v);
    }
    let why = v["message"].as_str().or(v["error"].as_str()).map(String::from);
    Err(why.unwrap_or_else(|| format!("the sensor refused ({code})")))
}

/// The connection as the sensor wants it: the outside address first. Err when there is none to cut.
pub fn ends<'a>(src: &'a str, src_port: u16, dst: &'a str, dst_port: u16) -> Result<(&'a str, u16, &'a str, u16), String> {
    let (Ok(a), Ok(b)) = (src.parse::<IpAddr>(), dst.parse::<IpAddr>()) else {
        return Err("this alert names no connection between two addresses".into());
    };
    if src_port == 0 || dst_port == 0 {
        return Err("this alert has no ports, so there is no connection to cut".into());
    }
    match (is_public(a), is_public(b)) {
        (true, _) => Ok((src, src_port, dst, dst_port)),
        (false, true) => Ok((dst, dst_port, src, src_port)),
        (false, false) => Err("both addresses are internal: isolate the device instead".into()),
    }
}

/// Resets the TCP connection once: both sides drop it, and can connect again.
pub async fn cut_connection(src: &str, src_port: u16, dst: &str, dst_port: u16) -> Result<String, String> {
    let (out, out_port, inside, in_port) = ends(src, src_port, dst, dst_port)?;
    let body = json!({ "src_ip": out, "src_port": out_port, "dst_ip": inside, "dst_port": in_port, "duration_hours": 1 });
    let v = sensor("block", body, &["blocked"]).await?;
    if v["rst_injected"] != json!(true) {
        return Err("the sensor could not send the reset".into());
    }
    Ok(format!("reset sent to the connection {out}:{out_port} - {inside}:{in_port}; a lasting block needs a firewall"))
}

/// Takes `ip` off the network and records it; the record's id.
pub async fn sensor_isolate(store: &ClickhouseStorage, tenant: &str, ip: &str, gateway: &str, by: &str, reason: &str) -> Result<String, String> {
    if !ip.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4() && !is_public(a) && !a.is_loopback()) {
        return Err(format!("{ip} is not an internal IPv4 address"));
    }
    let before = store.list_isolations(tenant).await.map_err(|e| e.to_string())?;
    let v = sensor("isolate", json!({ "target_ip": ip, "gateway_ip": gateway }), &["isolated", "already_isolated"]).await?;
    if v["status"] == json!("already_isolated") {
        if let Some(i) = before.iter().find(|i| i.target_ip == ip && i.enforcement == "arp") {
            return Ok(i.id.clone());
        }
    }
    let now = chrono::Utc::now().to_rfc3339();
    let i = DeviceIsolation {
        id: uuid::Uuid::new_v4().to_string(),
        tenant_id: tenant.into(),
        target_ip: ip.into(),
        gateway_ip: v["gateway_ip"].as_str().unwrap_or(gateway).into(),
        method: "arp".into(),
        enforcement: "arp".into(),
        enforcement_detail: v.to_string(),
        triggered_by: by.into(),
        sensor_id: String::new(),
        reason: reason.into(),
        status: "active".into(),
        created_at: now.clone(),
        updated_at: now,
    };
    if let Err(e) = store.insert_isolation(&i).await {
        // not on the list, nobody could lift it
        let undone = sensor_release(ip).await.is_ok();
        return Err(format!("the isolation could not be recorded ({e}); {}", if undone { "it was lifted again" } else { "the device may still be cut off" }));
    }
    Ok(i.id)
}

/// Ok also when the sensor does not hold it any more (it restarted).
pub async fn sensor_release(ip: &str) -> Result<(), String> {
    sensor("unisolate", json!({ "target_ip": ip }), &["unisolated", "not_found"]).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_to_cut_has_an_outside_end_and_ports() {
        assert_eq!(ends("203.0.113.9", 50000, "10.0.0.5", 443), Ok(("203.0.113.9", 50000, "10.0.0.5", 443)));
        assert_eq!(ends("10.0.0.5", 50000, "203.0.113.9", 443), Ok(("203.0.113.9", 443, "10.0.0.5", 50000)), "the outside end first");
        assert!(ends("10.0.0.5", 1, "10.0.0.6", 2).unwrap_err().contains("isolate"));
        assert!(ends("203.0.113.9", 0, "10.0.0.5", 443).unwrap_err().contains("ports"));
        assert!(ends("203.0.113.9", 1, "", 443).is_err());
    }

    #[tokio::test]
    async fn containment_is_held_when_the_guardrails_cannot_be_asked() {
        let pb = |action: &str, config: &str| SoarNativePlaybook {
            id: "p".into(), name: "p".into(), description: String::new(), enabled: 1,
            cond_field: String::new(), cond_op: String::new(), cond_value: String::new(),
            action_type: action.into(), action_config: config.into(), run_count: 0, last_run: None,
            created_at: String::new(), updated_at: String::new(), tenant_id: "t".into(),
        };
        let hit = SoarContext::default();
        for a in ["block_ip", "isolate_host", "nac_quarantine", "switch_port_shutdown", "edr_isolate"] {
            let (status, why) = gate(&pb(a, "{}"), &hit).await.unwrap_err();
            assert!(status == "failed" && why.starts_with("Nothing was done"), "{a}: {why}");
        }
        assert!(gate(&pb("slack", "{}"), &hit).await.is_ok());
        assert!(gate(&pb("slack", r#"{"require_approval":true}"#), &hit).await.is_err());
        assert!(slow(&pb("multi_step", "{}")) && !slow(&pb("create_case", "{}")));
    }
}
