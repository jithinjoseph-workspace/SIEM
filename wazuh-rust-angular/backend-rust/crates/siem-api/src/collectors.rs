//! The Collectors page (specs/provigil-collector-ova.md, C4): the client's collectors (Windows
//! collectors and Linux collector appliances) and the computers and devices seen through each.
//!
//! A collected computer is the entry `fwd-<collector agent id>-<host>` (log_intake.rs), kept in
//! `siem_agents` with its last event as its keepalive. A collector is an agent with collected
//! entries.
//!
//! `GET /api/v1/collectors` (SIEM, `siem-agents`).

use std::collections::BTreeMap;

use axum::extract::{Extension, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::agent_monitor::{COLLECTED_PREFIX, SILENT_SOURCE_SECS};
use crate::tenancy::AuthCtx;
use crate::AppState;

/// A collector with no keepalive for this long is offline (the agent monitor's limit).
const OFFLINE_SECS: i64 = 600;

/// A Windows computer the collector lists as not checking in (state not Active) and with nothing
/// for this long is not connected: a changed collector address or a stopped forwarding service.
/// Shorter than SILENT_SOURCE_SECS, which waits for quiet devices that log little.
const DISCONNECTED_SECS: i64 = 1800;

/// One stored or live entry: (id, name, ip, os, version, last seen in ms).
type Row = (String, String, String, String, String, i64);

/// The collector id and host of a collected entry.
pub fn split(id: &str) -> Option<(&str, &str)> {
    id.strip_prefix(COLLECTED_PREFIX)?.split_once('-')
}

/// Keeps the collectors and their computers: what a SIEM user without the EDR pages sees of the agents.
pub fn keep_collected(agents: &mut Vec<crate::Agent>) {
    let ids: std::collections::HashSet<String> = agents.iter().filter_map(|a| split(&a.id).map(|(c, _)| id_key(c))).collect();
    agents.retain(|a| a.id.starts_with(COLLECTED_PREFIX) || ids.contains(&id_key(&a.id)));
}

/// A Windows collector's last forwarding state: when it came (ms) and its rows (provigil-agent
/// `wef_status.rs`: subscription, computer, state, last_error, message, heartbeat).
pub type WefStatus = (i64, Vec<Value>);

/// Collector agent id (without leading zeros) -> its last forwarding state.
// shortcut: kept in memory; after a restart the page has it again within 5 minutes (the agent's
// interval); store it in ClickHouse if its history is wanted
fn wef() -> &'static std::sync::Mutex<std::collections::HashMap<String, WefStatus>> {
    static S: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, WefStatus>>> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

fn id_key(id: &str) -> String {
    id.parse::<u32>().map(|n| n.to_string()).unwrap_or_else(|_| id.to_string())
}

/// A collector's `wef_status` event (`gateway_api.rs`), at most 20,000 rows kept.
pub fn record_wef_status(collector: &str, ev: &Value) {
    let rows: Vec<Value> = ev["sources"].as_array().map(|a| a.iter().take(20_000).cloned().collect()).unwrap_or_default();
    wef().lock().unwrap().insert(id_key(collector), (chrono::Utc::now().timestamp_millis(), rows));
}

/// The forwarding state of `name` in `rows`: the worst of its subscriptions (an error first). A
/// name matches in full or by its first label (`pc-1` and `pc-1.corp.local`), case ignored.
fn forwarding_of<'a>(rows: &'a [Value], name: &str) -> Option<&'a Value> {
    let short = |s: &str| s.split('.').next().unwrap_or(s).to_ascii_lowercase();
    let (full, first) = (name.to_ascii_lowercase(), short(name));
    rows.iter()
        .filter(|r| r["computer"].as_str().is_some_and(|c| c.eq_ignore_ascii_case(&full) || short(c) == first))
        .max_by_key(|r| (r["last_error"].as_i64().unwrap_or(0) != 0, r["state"] != "Active"))
}

/// Collectors and their sources from the client's entries, at `now_ms`; `wef` per collector id
/// (as `id_key` gives it) adds each computer's forwarding state and lists computers that reach
/// the collector but send nothing.
// shortcut: no events per second or backlog of the collector itself (the agent does not report
// them yet); add them to its keepalive when the page needs them
pub fn build(rows: &[Row], now_ms: i64, wef: &std::collections::HashMap<String, WefStatus>) -> Value {
    let by_id: BTreeMap<&str, &Row> = rows.iter().map(|r| (r.0.as_str(), r)).collect();
    let mut sources: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        if let Some((collector, _)) = split(&r.0) {
            sources.entry(collector).or_default().push(r);
        }
    }
    // a Windows collector whose computers all fail has no collected entry yet, only its state
    for r in rows.iter().filter(|r| !r.0.starts_with(COLLECTED_PREFIX) && wef.get(&id_key(&r.0)).is_some_and(|w| !w.1.is_empty())) {
        sources.entry(r.0.as_str()).or_default();
    }
    let age = |ms: i64| (now_ms - ms).max(0) / 1000;
    let collectors: Vec<Value> = sources
        .into_iter()
        .map(|(cid, mut list)| {
            list.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
            let own = by_id.get(cid);
            let silent = list.iter().filter(|r| age(r.5) > SILENT_SOURCE_SECS).count();
            let active_hour = list.iter().filter(|r| age(r.5) <= 3600).count();
            let state = wef.get(&id_key(cid));
            let st_rows = state.map(|s| s.1.as_slice()).unwrap_or_default();
            // computers that reach the collector but have no entry: nothing of theirs arrived
            let mut waiting: BTreeMap<String, &Value> = BTreeMap::new();
            for r in st_rows {
                let c = r["computer"].as_str().unwrap_or_default();
                if !c.is_empty() && !list.iter().any(|l| forwarding_of(std::slice::from_ref(r), &l.1).is_some()) {
                    let e = waiting.entry(c.to_ascii_lowercase()).or_insert(r);
                    if r["last_error"].as_i64().unwrap_or(0) != 0 {
                        *e = r;
                    }
                }
            }
            let disconnected = |r: &Row| age(r.5) > DISCONNECTED_SECS && forwarding_of(st_rows, &r.1).is_some_and(|f| f["state"] != "Active");
            let failing = list.iter().filter(|l| forwarding_of(st_rows, &l.1).is_some_and(|f| f["last_error"].as_i64().unwrap_or(0) != 0)).count()
                + waiting.values().filter(|r| r["last_error"].as_i64().unwrap_or(0) != 0).count();
            json!({
                "forwarding_read_ms": state.map(|s| s.0),
                "failing": failing,
                "disconnected": list.iter().filter(|r| disconnected(r)).count(),
                "waiting": waiting.values().map(|r| json!({
                    "computer": r["computer"], "state": r["state"], "last_error": r["last_error"], "message": r["message"],
                })).collect::<Vec<_>>(),
                "id": cid,
                "name": own.map(|r| r.1.as_str()).unwrap_or(cid),
                "ip": own.map(|r| r.2.as_str()).unwrap_or(""),
                "os": own.map(|r| r.3.as_str()).unwrap_or(""),
                "version": own.map(|r| r.4.as_str()).unwrap_or(""),
                "online": own.is_some_and(|r| age(r.5) <= OFFLINE_SECS),
                "last_seen_ms": own.map(|r| r.5),
                "sources": list.len(),
                "active_last_hour": active_hour,
                "silent": silent,
                "kind": if !st_rows.is_empty() || list.iter().any(|r| r.3.starts_with("Windows")) { "windows" } else { "linux" },
                "items": list.iter().map(|r| json!({
                    "id": r.0, "name": r.1, "ip": r.2, "os": r.3, "last_event_ms": r.5,
                    "silent": age(r.5) > SILENT_SOURCE_SECS,
                    "disconnected": disconnected(r),
                    "forwarding": forwarding_of(st_rows, &r.1).map(|f| json!({ "state": f["state"], "last_error": f["last_error"], "message": f["message"], "heartbeat": f["heartbeat"] })),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "collectors": collectors, "silent_after_hours": SILENT_SOURCE_SECS / 3600 })
}

pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let mut rows: BTreeMap<String, Row> = state
        .db
        .fetch_agents(&tenant)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.id.clone(), (r.id, r.name, r.ip, r.os, r.version, r.last_keepalive)))
        .collect();
    // live entries are newer than the stored ones (a stored row is written at most every minute)
    {
        let tenants = state.agent_tenants.read().unwrap().clone();
        let agents = state.agents.read().unwrap();
        for (id, a) in agents.iter().filter(|(id, _)| tenants.get(*id) == Some(&tenant)) {
            let ms = a.last_keepalive.timestamp_millis();
            let e = rows.entry(id.clone()).or_insert_with(|| (id.clone(), a.name.clone(), a.ip.clone(), a.os.clone(), a.version.clone(), ms));
            e.5 = e.5.max(ms);
        }
    }
    let rows: Vec<Row> = rows.into_values().collect();
    let states = wef().lock().unwrap().clone();
    let mut v = build(&rows, chrono::Utc::now().timestamp_millis(), &states);
    // the Linux collector's first-boot screen pins the CA after the admin compares this
    v["ca_sha256"] = json!(crate::agent_tls::ca_pem().and_then(ca_fingerprint));
    Json(v).into_response()
}

/// The SHA-256 fingerprint of a PEM certificate, upper-case hex with colons (as openssl prints it).
pub fn ca_fingerprint(pem: &str) -> Option<String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let b64: String = pem.lines().skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE")).skip(1)
        .take_while(|l| !l.starts_with("-----END")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    Some(Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, name: &str, os: &str, ms: i64) -> Row {
        (id.into(), name.into(), "10.0.0.1".into(), os.into(), "1.0".into(), ms)
    }

    #[test]
    fn collectors_and_their_sources() {
        let now = 100 * 86_400_000;
        let rows = vec![
            row("042", "wec01", "Windows Server 2022", now - 30_000),
            row("fwd-042-pc-1", "PC-1", "Windows (collected)", now - 60_000),
            row("fwd-042-pc-2", "pc-2", "Windows (collected)", now - 2 * 86_400_000),
            row("077", "lin-ova", "Ubuntu 24.04", now - 3_600_000),
            row("fwd-077-fw-01", "fw-01", "Network Appliance (Syslog)", now - 1000),
            row("001", "laptop", "Windows 11", now),
        ];
        let v = build(&rows, now, &Default::default());
        let c = v["collectors"].as_array().unwrap();
        assert_eq!(c.len(), 2, "an agent without collected entries is not a collector");
        assert_eq!((c[0]["name"].as_str(), c[0]["sources"].as_u64(), c[0]["silent"].as_u64(), c[0]["online"].as_bool()), (Some("wec01"), Some(2), Some(1), Some(true)));
        assert_eq!(c[0]["kind"], "windows");
        assert_eq!(c[0]["items"][0]["name"], "PC-1");
        assert_eq!(c[0]["items"][1]["silent"], true);
        assert_eq!((c[1]["kind"].as_str(), c[1]["online"].as_bool()), (Some("linux"), Some(false)));
        assert_eq!(split("fwd-042-pc-1.corp.local"), Some(("042", "pc-1.corp.local")));
        assert_eq!(split("042"), None);
    }

    #[tokio::test]
    async fn a_siem_user_sees_collectors_and_their_computers_only() {
        let state = crate::test_state::state().await;
        for id in ["042", "fwd-042-pc-1", "001"] {
            let a = serde_json::from_value(json!({ "id": id, "name": id, "ip": "any", "os": "Windows", "version": "1", "status": "active", "last_keepalive": chrono::Utc::now(), "os_type": "windows", "scan_status": {} })).unwrap();
            state.agents.write().unwrap().insert(id.into(), a);
        }
        let mut list: Vec<_> = state.agents.read().unwrap().values().cloned().collect();
        keep_collected(&mut list);
        let mut ids: Vec<_> = list.iter().map(|a| a.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, ["042", "fwd-042-pc-1"], "no EDR endpoint");
    }

    #[test]
    fn forwarding_state_per_computer_and_waiting_ones() {
        let now = 100 * 86_400_000;
        let rows = vec![
            row("042", "wec01", "Windows Server 2022", now),
            row("fwd-042-pc-1.corp.local", "PC-1.corp.local", "Windows (collected)", now),
            row("043", "wec02", "Windows Server 2022", now),
            row("001", "laptop", "Windows 11", now),
        ];
        let st = |c: &str, state: &str, err: i64| json!({ "subscription": "ProVigil-Security", "computer": c, "state": state, "last_error": err, "message": if err != 0 { "Access is denied." } else { "" }, "heartbeat": "" });
        let mut wef = std::collections::HashMap::new();
        // the short name in the state, the full name in the entry: one computer; pc-9 never sent
        wef.insert("42".to_string(), (now, vec![st("PC-1", "Active", 0), st("pc-9", "Inactive", 5)]));
        // every computer of wec02 fails: wec02 shows all the same
        wef.insert("43".to_string(), (now, vec![st("pc-20", "Trying", 5)]));
        // another client's collector id is never looked at: only this client's rows are
        wef.insert("99".to_string(), (now, vec![st("x", "Active", 0)]));
        let v = build(&rows, now, &wef);
        let c = v["collectors"].as_array().unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0]["items"][0]["forwarding"]["state"], "Active");
        assert_eq!((c[0]["waiting"][0]["computer"].as_str(), c[0]["failing"].as_u64()), (Some("pc-9"), Some(1)));
        assert_eq!((c[1]["name"].as_str(), c[1]["sources"].as_u64(), c[1]["failing"].as_u64(), c[1]["kind"].as_str()), (Some("wec02"), Some(0), Some(1), Some("windows")));
        assert_eq!((c[0]["items"][0]["disconnected"].as_bool(), c[0]["disconnected"].as_u64()), (Some(false), Some(0)));
    }

    #[test]
    fn a_computer_that_stopped_checking_in_is_not_connected() {
        let now = 100 * 86_400_000;
        let st = |c: &str, state: &str| json!({ "subscription": "ProVigil-Security", "computer": c, "state": state, "last_error": 0, "message": "", "heartbeat": "" });
        let rows = vec![
            row("042", "wec01", "Windows Server 2022", now),
            // inactive and nothing for 40 minutes: not connected
            row("fwd-042-pc-1", "PC-1", "Windows (collected)", now - 40 * 60_000),
            // inactive but sent 10 minutes ago: not yet
            row("fwd-042-pc-2", "PC-2", "Windows (collected)", now - 10 * 60_000),
            // active and quiet for 40 minutes: connected, just quiet
            row("fwd-042-pc-3", "PC-3", "Windows (collected)", now - 40 * 60_000),
        ];
        let mut wef = std::collections::HashMap::new();
        wef.insert("42".to_string(), (now, vec![st("PC-1", "Inactive"), st("PC-2", "Inactive"), st("PC-3", "Active")]));
        let v = build(&rows, now, &wef);
        let c = &v["collectors"][0];
        let d: Vec<bool> = c["items"].as_array().unwrap().iter().map(|i| i["disconnected"].as_bool().unwrap()).collect();
        assert_eq!((d, c["disconnected"].as_u64()), (vec![true, false, false], Some(1)));
    }

    #[test]
    fn ca_fingerprint_matches_openssl() {
        // openssl x509 -noout -fingerprint -sha256 -in tests/certs/ca.pem
        let pem = include_str!("../../provigil-agent/tests/certs/ca.pem");
        let fp = ca_fingerprint(pem).unwrap();
        assert_eq!(fp, "73:9F:01:07:08:26:67:94:90:95:26:18:5A:D9:19:5D:50:4B:9A:C1:B3:57:A1:C2:48:99:DA:26:BC:6E:9E:03");
    }
}
