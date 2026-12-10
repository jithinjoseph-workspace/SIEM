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

/// One stored or live entry: (id, name, ip, os, version, last seen in ms).
type Row = (String, String, String, String, String, i64);

/// The collector id and host of a collected entry.
pub fn split(id: &str) -> Option<(&str, &str)> {
    id.strip_prefix(COLLECTED_PREFIX)?.split_once('-')
}

/// Collectors and their sources from the client's entries, at `now_ms`.
// shortcut: a collector shows once its first computer has sent through it, and without its own
// events per second or backlog (the agent does not report them yet); add them to its keepalive
// when the page needs them
pub fn build(rows: &[Row], now_ms: i64) -> Value {
    let by_id: BTreeMap<&str, &Row> = rows.iter().map(|r| (r.0.as_str(), r)).collect();
    let mut sources: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        if let Some((collector, _)) = split(&r.0) {
            sources.entry(collector).or_default().push(r);
        }
    }
    let age = |ms: i64| (now_ms - ms).max(0) / 1000;
    let collectors: Vec<Value> = sources
        .into_iter()
        .map(|(cid, mut list)| {
            list.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
            let own = by_id.get(cid);
            let silent = list.iter().filter(|r| age(r.5) > SILENT_SOURCE_SECS).count();
            let active_hour = list.iter().filter(|r| age(r.5) <= 3600).count();
            json!({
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
                "kind": if list.iter().any(|r| r.3.starts_with("Windows")) { "windows" } else { "linux" },
                "items": list.iter().map(|r| json!({
                    "id": r.0, "name": r.1, "ip": r.2, "os": r.3, "last_event_ms": r.5,
                    "silent": age(r.5) > SILENT_SOURCE_SECS,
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
    let mut v = build(&rows, chrono::Utc::now().timestamp_millis());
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
        let v = build(&rows, now);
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

    #[test]
    fn ca_fingerprint_matches_openssl() {
        // openssl x509 -noout -fingerprint -sha256 -in tests/certs/ca.pem
        let pem = include_str!("../../provigil-agent/tests/certs/ca.pem");
        let fp = ca_fingerprint(pem).unwrap();
        assert_eq!(fp, "73:9F:01:07:08:26:67:94:90:95:26:18:5A:D9:19:5D:50:4B:9A:C1:B3:57:A1:C2:48:99:DA:26:BC:6E:9E:03");
    }
}
