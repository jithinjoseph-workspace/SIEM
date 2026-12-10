//! UEBA, user analytics (specs/ueba.md, "User analytics"):
//!
//! - **Every user profiled, every hour**: 12 numbers per account from its last 7 days of Windows
//!   security events (logons, failures, computers, source addresses, remote desktop and network
//!   logons, night and weekend shares, special privileges, explicit credentials, processes,
//!   account changes). An isolation forest scores how unusual each user is among all users; k-means
//!   (k by silhouette) puts users who work alike in peer groups, and a user far from its group is a
//!   peer outlier (shared algorithms: `provigil_common::ml`, as the NDR's host models).
//!   Stored in `siem_user_scores` (30 days). A user who is unusual or a peer outlier and has a
//!   reason raises **930007** once a day.
//! - `GET /api/v1/ueba/all-users`: every user ranked (behaviour and alerts; AD users without any
//!   activity listed last), with department, peer group and reasons.
//! - `GET /api/v1/ueba/sessions?days=1&user=&all=`: logon sessions (logon → logoff) of privileged
//!   accounts (or all), with the computer, the logon type, the address and the admin rights.
//! - `GET /api/v1/ueba/activity?minutes=15&user=`: what users are doing now, newest first.

use std::collections::HashMap;

use axum::extract::{Extension, Query, State};
use axum::Json;
use clickhouse::Row;
use provigil_common::ml as algo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_user_scores (run_ts DateTime, user String, anomaly Float32, peer_group UInt16, peer_ratio Float32, flagged UInt8, features String, reasons Array(String)) ENGINE = MergeTree ORDER BY (run_ts, user) TTL run_ts + INTERVAL 30 DAY";
const MIN_USERS: usize = 20;
const ANOMALY: f64 = 0.62;
const PEER: f64 = 1.5;
const REASON_Z: f64 = 3.0;
const SEED: u64 = 0x05e1_ab1e;

pub const NAMES: [&str; 12] = [
    "logons", "failed_logons", "computers", "source_addresses", "remote_desktop_logons", "network_logons",
    "night_share", "weekend_share", "admin_rights_uses", "explicit_credentials", "processes", "account_changes",
];
const RATIO: [bool; 12] = [false, false, false, false, false, false, true, true, false, false, false, false];

/// The account an event belongs to, and the event's ID, from one stored Windows event.
const EV: &str = "SELECT timestamp, agent_id, JSONExtractString(raw_metadata, 'hostname') AS agent_name, JSONExtractString(raw_metadata, 'data_json') AS dj FROM siem_events \
     WHERE timestamp >= ? AND timestamp < ? AND position(raw_metadata, 'Microsoft-Windows-Security-Auditing') > 0";
const EID: &str = "JSONExtractString(dj, 'win', 'system', 'eventID')";
const ACCOUNT: &str = "lower(arrayElement(splitByChar('\\\\', if(JSONExtractString(dj, 'win', 'system', 'eventID') IN ('4624', '4625', '4634', '4647'), \
     JSONExtractString(dj, 'win', 'eventdata', 'targetUserName'), JSONExtractString(dj, 'win', 'eventdata', 'subjectUserName'))), -1))";

#[derive(Row, Deserialize)]
struct FeatureRow {
    user: String,
    v: Vec<f64>,
}

#[derive(Row, Serialize, Deserialize, Clone)]
pub struct ScoreRow {
    run_ts: u32,
    user: String,
    anomaly: f32,
    peer_group: u16,
    peer_ratio: f32,
    flagged: u8,
    features: String,
    reasons: Vec<String>,
}

fn feature_sql() -> String {
    let logon = format!("{EID} = '4624'");
    let lt = "JSONExtractString(dj, 'win', 'eventdata', 'logonType')";
    let ip = "JSONExtractString(dj, 'win', 'eventdata', 'ipAddress')";
    let hour = "toHour(toDateTime(intDiv(timestamp, 1000)))";
    let dow = "toDayOfWeek(toDateTime(intDiv(timestamp, 1000)))";
    let share = |cond: String| format!("if(countIf({logon}) = 0, 0, countIf({logon} AND {cond}) / countIf({logon}))");
    format!(
        "SELECT {ACCOUNT} AS user, [toFloat64(countIf({logon})), toFloat64(countIf({EID} = '4625')), \
            toFloat64(uniqIf(lower(JSONExtractString(dj, 'win', 'system', 'computer')), {logon})), \
            toFloat64(uniqIf({ip}, {logon} AND {ip} NOT IN ('', '-', '::1', '127.0.0.1'))), \
            toFloat64(countIf({logon} AND {lt} = '10')), toFloat64(countIf({logon} AND {lt} = '3')), \
            toFloat64({night}), toFloat64({weekend}), \
            toFloat64(countIf({EID} = '4672')), toFloat64(countIf({EID} = '4648')), toFloat64(countIf({EID} = '4688')), \
            toFloat64(countIf({EID} IN ('4720', '4722', '4723', '4724', '4725', '4726', '4728', '4732', '4738', '4740', '4756')))] AS v \
         FROM ({EV}) GROUP BY user HAVING count() >= 5 ORDER BY count() DESC LIMIT 50000",
        night = share(format!("({hour} >= 23 OR {hour} < 5)")),
        weekend = share(format!("{dow} >= 6")),
    )
}

pub struct Scored {
    pub anomaly: f64,
    pub group: usize,
    pub peer_ratio: f64,
    pub flagged: bool,
    pub reasons: Vec<String>,
}

/// Scores users. Empty below MIN_USERS.
pub fn analyze(rows: &[Vec<f64>]) -> Vec<Scored> {
    if rows.len() < MIN_USERS {
        return Vec::new();
    }
    let t: Vec<Vec<f64>> = rows.iter().map(|r| r.iter().zip(RATIO).map(|(v, ratio)| if ratio { *v } else { v.max(0.0).ln_1p() }).collect()).collect();
    let floor: Vec<f64> = RATIO.iter().map(|r| if *r { 0.1 } else { 0.5 }).collect();
    let (z, _) = algo::robust_scale(&t, &floor);
    let typical: Vec<f64> = (0..12).map(|d| algo::median(&rows.iter().map(|r| r[d]).collect::<Vec<_>>())).collect();
    let forest = algo::IsolationForest::fit(&z, 100, 256, SEED);
    let (centroids, groups) = algo::best_kmeans(&z, 8, 2000, SEED);
    let dist = |p: &[f64], c: &[f64]| p.iter().zip(c).map(|(a, b)| (a - b) * (a - b)).sum::<f64>().sqrt();
    let size: Vec<usize> = (0..centroids.len()).map(|g| groups.iter().filter(|x| **x == g).count()).collect();
    let q95: Vec<f64> = (0..centroids.len()).map(|g| {
        let mut d: Vec<f64> = z.iter().zip(&groups).filter(|(_, x)| **x == g).map(|(p, _)| dist(p, &centroids[g])).collect();
        d.sort_by(|a, b| a.total_cmp(b));
        d.get(((d.len() as f64 * 0.95) as usize).min(d.len().saturating_sub(1))).copied().unwrap_or(0.0).max(1.0)
    }).collect();
    let real: Vec<usize> = (0..centroids.len()).filter(|g| size[*g] >= 5).collect();
    z.iter().enumerate().map(|(i, p)| {
        let g = groups[i];
        // a user in a group of fewer than 5 (often alone) is measured against the nearest real group
        let (group, peer_ratio) = if size[g] >= 5 || real.is_empty() {
            (g, dist(p, &centroids[g]) / q95[g])
        } else {
            real.iter().map(|r| (*r, dist(p, &centroids[*r]) / q95[*r])).min_by(|a, b| a.1.total_cmp(&b.1)).unwrap_or((g, 0.0))
        };
        let anomaly = forest.score(p);
        let mut high: Vec<(usize, f64)> = p.iter().copied().enumerate().filter(|(_, v)| *v >= REASON_Z).collect();
        high.sort_by(|a, b| b.1.total_cmp(&a.1));
        let reasons: Vec<String> = high.iter().take(3).map(|(d, _)| {
            let (v, t) = (rows[i][*d], typical[*d]);
            let name = NAMES[*d].replace('_', " ");
            if RATIO[*d] { format!("{name} {:.0}% (typical user {:.0}%)", v * 100.0, t * 100.0) } else { format!("{name} {v:.0} in 7 days (typical user {t:.0})") }
        }).collect();
        let flagged = (anomaly >= ANOMALY || peer_ratio > PEER) && !reasons.is_empty();
        Scored { anomaly, group, peer_ratio, flagged, reasons }
    }).collect()
}

/// The hourly pass for one client: scores every user; 930007 for flagged users not flagged in
/// the last 24 hours.
pub async fn run(state: &AppState, tenant: &str, current: i64) -> Vec<siem_core::Alert> {
    let end = ((current + 1) * 3_600_000) as u64;
    let db = state.db.tenant_client(tenant);
    let rows = match db.query(&feature_sql()).bind(end.saturating_sub(7 * 86_400_000)).bind(end).fetch_all::<FeatureRow>().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("UEBA users [{tenant}]: {e}");
            return Vec::new();
        }
    };
    let rows: Vec<FeatureRow> = rows.into_iter().filter(|r| crate::ueba_identity::person(&r.user) && r.v.len() == 12).collect();
    let vecs: Vec<Vec<f64>> = rows.iter().map(|r| r.v.clone()).collect();
    let scored = tokio::task::spawn_blocking(move || analyze(&vecs)).await.unwrap_or_default();
    if scored.is_empty() {
        return Vec::new();
    }
    let recent: Vec<String> = db.query("SELECT DISTINCT user FROM siem_user_scores WHERE flagged = 1 AND run_ts > now() - INTERVAL 24 HOUR")
        .fetch_all::<String>().await.unwrap_or_default();
    let run_ts = chrono::Utc::now().timestamp() as u32;
    let mut out = Vec::new();
    match db.insert::<ScoreRow>("siem_user_scores") {
        Ok(mut ins) => {
            for (r, s) in rows.iter().zip(&scored) {
                let features: serde_json::Map<String, Value> = NAMES.iter().zip(&r.v).map(|(n, x)| (n.to_string(), json!(x))).collect();
                let _ = ins.write(&ScoreRow { run_ts, user: r.user.clone(), anomaly: s.anomaly as f32, peer_group: s.group as u16, peer_ratio: s.peer_ratio as f32,
                    flagged: s.flagged as u8, features: Value::Object(features).to_string(), reasons: s.reasons.clone() }).await;
            }
            if let Err(e) = ins.end().await {
                tracing::warn!("UEBA users [{tenant}]: store: {e}");
            }
        }
        Err(e) => tracing::warn!("UEBA users [{tenant}]: {e}"),
    }
    for (r, s) in rows.iter().zip(&scored).filter(|(r, s)| s.flagged && !recent.contains(&r.user)) {
        let how = if s.anomaly >= ANOMALY { format!("unusual among all {} users (score {:.2}, 0.5 is ordinary)", rows.len(), s.anomaly) } else { format!("unlike the users who usually work like it ({:.1} × the group's spread)", s.peer_ratio) };
        out.push(crate::ueba_identity::alert(tenant, 930007, 8, ("T1078", "Defense Evasion", "Valid Accounts"),
            format!("UEBA: unusual behaviour of user {}", r.user),
            format!("User {}'s last 7 days are {how}: {}.", r.user, s.reasons.join("; ")),
            &r.user, ("", "UEBA"), None,
            json!({ "model": "user behaviour", "entity": r.user, "anomaly": s.anomaly, "peer_group": s.group, "peer_ratio": s.peer_ratio, "reasons": s.reasons })));
    }
    out
}

#[derive(Deserialize)]
pub struct AllQuery {
    days: Option<u32>,
}

/// `GET /api/v1/ueba/all-users`: every user, most worrying first.
pub async fn all_users(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<AllQuery>) -> Json<Value> {
    let tenant = ctx.scope();
    let db = state.db.tenant_client(&tenant);
    let scores = db.query("SELECT ?fields FROM siem_user_scores WHERE run_ts = (SELECT max(run_ts) FROM siem_user_scores)")
        .fetch_all::<ScoreRow>().await.unwrap_or_default();
    let days = q.days.unwrap_or(7).clamp(1, 90);
    let alerts = crate::ueba_identity::alert_rules(&state, &tenant, days).await;
    let ad: HashMap<String, crate::ad::AdObject> = crate::ad::objects(&state, &tenant).await.into_iter()
        .filter(|o| o.kind == "user").map(|o| (o.sam.to_lowercase(), o)).collect();
    let mut seen = std::collections::HashSet::new();
    let mut users: Vec<Value> = Vec::new();
    let mut add = |u: &str, s: Option<&ScoreRow>| {
        if !seen.insert(u.to_string()) {
            return;
        }
        let o = ad.get(u);
        let rules = alerts.get(u).cloned().unwrap_or_default();
        let (privileged, executive) = (o.is_some_and(|o| o.privileged == 1), o.is_some_and(|o| o.executive == 1));
        let alert_risk = crate::ueba_identity::risk(&rules, privileged, executive);
        let behaviour = s.map(|s| ((s.anomaly as f64 - 0.5) * 200.0).clamp(0.0, 100.0).max(if s.flagged == 1 { 50.0 } else { 0.0 }).round()).unwrap_or(0.0);
        let mut reasons: Vec<String> = s.map(|s| s.reasons.clone()).unwrap_or_default();
        reasons.extend(rules.iter().take(3).map(|(d, n, l)| format!("{n} × {d} (level {l})")));
        users.push(json!({
            "user": u, "risk": alert_risk.max(behaviour), "alert_risk": alert_risk, "behaviour": behaviour,
            "flagged": s.is_some_and(|s| s.flagged == 1), "peer_group": s.map(|s| s.peer_group), "peer_ratio": s.map(|s| s.peer_ratio),
            "alerts": rules.iter().map(|r| r.1).sum::<u64>(), "active": s.is_some(),
            "features": s.and_then(|s| serde_json::from_str::<Value>(&s.features).ok()),
            "department": o.map(|o| o.department.clone()).unwrap_or_default(), "title": o.map(|o| o.title.clone()).unwrap_or_default(),
            "privileged": privileged, "executive": executive, "enabled": o.map(|o| o.enabled == 1),
            "reasons": reasons,
        }));
    };
    for s in &scores {
        add(&s.user, Some(s));
    }
    for u in alerts.keys() {
        add(u, None);
    }
    // directory users with no activity at all (dormant, or not monitored)
    for (u, o) in &ad {
        if o.service == 0 {
            add(u, None);
        }
    }
    users.sort_by(|a, b| b["risk"].as_f64().partial_cmp(&a["risk"].as_f64()).unwrap_or(std::cmp::Ordering::Equal)
        .then(b["active"].as_bool().cmp(&a["active"].as_bool())));
    let groups = scores.iter().map(|s| s.peer_group).collect::<std::collections::BTreeSet<_>>().len();
    Json(json!({ "status": "ok", "scored_at": scores.first().map(|s| s.run_ts), "groups": groups, "users": users }))
}

#[derive(Row, Deserialize)]
struct Ev {
    timestamp: u64,
    agent_name: String,
    user: String,
    eid: String,
    computer: String,
    logon_id: String,
    logon_type: String,
    ip: String,
    detail: String,
}

fn ev_sql(extra: &str) -> String {
    format!(
        "SELECT timestamp, agent_name, {ACCOUNT} AS user, {EID} AS eid, lower(JSONExtractString(dj, 'win', 'system', 'computer')) AS computer, \
            if({EID} IN ('4624', '4634', '4647'), JSONExtractString(dj, 'win', 'eventdata', 'targetLogonId'), JSONExtractString(dj, 'win', 'eventdata', 'subjectLogonId')) AS logon_id, \
            JSONExtractString(dj, 'win', 'eventdata', 'logonType') AS logon_type, JSONExtractString(dj, 'win', 'eventdata', 'ipAddress') AS ip, \
            multiIf({EID} = '4688', JSONExtractString(dj, 'win', 'eventdata', 'newProcessName'), {EID} = '4648', JSONExtractString(dj, 'win', 'eventdata', 'targetUserName'), \
                    {EID} = '4625', JSONExtractString(dj, 'win', 'eventdata', 'failureReason'), JSONExtractString(dj, 'win', 'eventdata', 'targetUserName')) AS detail \
         FROM ({EV}) WHERE {extra}"
    )
}

#[derive(Deserialize)]
pub struct SessionsQuery {
    days: Option<u32>,
    user: Option<String>,
    all: Option<bool>,
}

/// `GET /api/v1/ueba/sessions`: logon sessions with their end and admin rights.
pub async fn sessions(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<SessionsQuery>) -> Json<Value> {
    let tenant = ctx.scope();
    let end = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let start = end.saturating_sub(q.days.unwrap_or(1).clamp(1, 7) as u64 * 86_400_000);
    let flags = crate::ad::user_flags(&state, &tenant).await;
    let user = q.user.clone().unwrap_or_default().to_lowercase();
    let mut wanted: Vec<String> = if !user.is_empty() { vec![user] } else { flags.iter().filter(|(_, f)| f.0).map(|(u, _)| u.clone()).collect() };
    let all = q.all.unwrap_or(false) && wanted.len() != 1;
    if all {
        wanted.clear();
    } else if wanted.is_empty() {
        return Json(json!({ "status": "ok", "sessions": [], "note": "No privileged accounts are known: connect Active Directory, or pick a user." }));
    }
    let filter = format!("{EID} IN ('4624', '4634', '4647', '4672') {}", if all { "" } else { "AND has(?, user)" });
    let mut qy = state.db.tenant_client(&tenant).query(&format!("{} ORDER BY timestamp LIMIT 200000", ev_sql(&filter))).bind(start).bind(end);
    if !all {
        qy = qy.bind(&wanted);
    }
    let evs = match qy.fetch_all::<Ev>().await {
        Ok(e) => e,
        Err(e) => return Json(json!({ "status": "error", "message": e.to_string() })),
    };
    Json(json!({ "status": "ok", "sessions": build_sessions(&evs, &flags, end) }))
}

/// Logon (4624) → logoff (4634 / 4647) on the same computer and logon ID; 4672 marks admin rights.
fn build_sessions(evs: &[Ev], flags: &HashMap<String, (bool, bool, bool)>, now: u64) -> Vec<Value> {
    let mut open: HashMap<(String, String), usize> = HashMap::new();
    let mut out: Vec<(u64, Value)> = Vec::new();
    for e in evs.iter().filter(|e| crate::ueba_identity::person(&e.user)) {
        let key = (e.computer.clone(), e.logon_id.clone());
        match e.eid.as_str() {
            "4624" => {
                let kind = match e.logon_type.as_str() { "2" => "at the keyboard", "3" => "network", "4" => "batch", "5" => "service", "7" => "unlock", "10" => "remote desktop", "11" => "cached", t => t };
                open.insert(key, out.len());
                out.push((e.timestamp, json!({ "user": e.user, "computer": e.computer, "type": kind, "address": e.ip, "start": e.timestamp, "end": null,
                    "minutes": null, "admin_rights": false, "privileged_account": flags.get(&e.user).is_some_and(|f| f.0) })));
            }
            "4672" => if let Some(i) = open.get(&key) { out[*i].1["admin_rights"] = json!(true) },
            _ => if let Some(i) = open.remove(&key) {
                out[i].1["end"] = json!(e.timestamp);
                out[i].1["minutes"] = json!((e.timestamp.saturating_sub(out[i].0)) / 60_000);
            },
        }
    }
    for i in open.values() {
        out[*i].1["minutes"] = json!((now.saturating_sub(out[*i].0)) / 60_000);
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out.into_iter().take(5000).map(|x| x.1).collect()
}

#[derive(Deserialize)]
pub struct ActivityQuery {
    minutes: Option<u32>,
    user: Option<String>,
}

/// `GET /api/v1/ueba/activity`: users' Windows activity of the last minutes, newest first.
pub async fn activity(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<ActivityQuery>) -> Json<Value> {
    let tenant = ctx.scope();
    let end = chrono::Utc::now().timestamp_millis().max(0) as u64 + 60_000;
    let start = end.saturating_sub(q.minutes.unwrap_or(15).clamp(1, 1440) as u64 * 60_000 + 60_000);
    let user = q.user.clone().unwrap_or_default().to_lowercase();
    let filter = format!("{EID} IN ('4624', '4625', '4634', '4647', '4648', '4672', '4688', '4720', '4722', '4724', '4725', '4726', '4728', '4732', '4740', '4756') {}",
        if user.is_empty() { "" } else { "AND user = ?" });
    let mut qy = state.db.tenant_client(&tenant).query(&format!("{} ORDER BY timestamp DESC LIMIT 1000", ev_sql(&filter))).bind(start).bind(end);
    if !user.is_empty() {
        qy = qy.bind(&user);
    }
    let evs = match qy.fetch_all::<Ev>().await {
        Ok(e) => e,
        Err(e) => return Json(json!({ "status": "error", "message": e.to_string() })),
    };
    let flags = crate::ad::user_flags(&state, &tenant).await;
    let rows: Vec<Value> = evs.iter().filter(|e| crate::ueba_identity::person(&e.user)).map(|e| json!({
        "at": e.timestamp, "user": e.user, "computer": if e.computer.is_empty() { &e.agent_name } else { &e.computer },
        "what": describe(e), "event": e.eid, "privileged_account": flags.get(&e.user).is_some_and(|f| f.0),
    })).collect();
    Json(json!({ "status": "ok", "events": rows }))
}

fn describe(e: &Ev) -> String {
    let from = if e.ip.is_empty() || e.ip == "-" { String::new() } else { format!(" from {}", e.ip) };
    match e.eid.as_str() {
        "4624" => format!("signed in (logon type {}){from}", e.logon_type),
        "4625" => format!("failed to sign in{from}{}", if e.detail.is_empty() { String::new() } else { format!(": {}", e.detail) }),
        "4634" | "4647" => "signed out".into(),
        "4648" => format!("used the credentials of {}", e.detail),
        "4672" => "was given admin rights".into(),
        "4688" => format!("started {}", e.detail),
        "4720" => format!("created account {}", e.detail),
        "4722" => format!("enabled account {}", e.detail),
        "4724" => format!("reset the password of {}", e.detail),
        "4725" => format!("disabled account {}", e.detail),
        "4726" => format!("deleted account {}", e.detail),
        "4728" | "4732" | "4756" => "added a member to a security group".into(),
        "4740" => format!("account {} was locked out", e.detail),
        x => format!("event {x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(t: u64, user: &str, eid: &str, id: &str, lt: &str) -> Ev {
        Ev { timestamp: t, agent_name: String::new(), user: user.into(), eid: eid.into(), computer: "pc1".into(), logon_id: id.into(), logon_type: lt.into(), ip: String::new(), detail: String::new() }
    }

    #[test]
    fn users_scored_and_sessions_built() {
        // 40 office users and one who logs on to 60 computers at night with admin rights
        let mut rows: Vec<Vec<f64>> = (0..40).map(|i| vec![40.0 + (i % 5) as f64, 1.0, 1.0 + (i % 2) as f64, 1.0, 0.0, 5.0, 0.02, 0.0, 0.0, 0.0, 300.0 + i as f64, 0.0]).collect();
        rows.push(vec![400.0, 30.0, 60.0, 20.0, 50.0, 300.0, 0.7, 0.4, 200.0, 40.0, 900.0, 5.0]);
        let s = analyze(&rows);
        assert!(s[40].flagged && !s[40].reasons.is_empty(), "{} {}", s[40].anomaly, s[40].peer_ratio);
        assert!(s[..40].iter().filter(|x| x.flagged).count() <= 2);
        assert!(analyze(&rows[..5]).is_empty());

        let flags = HashMap::from([("adm".to_string(), (true, false, true))]);
        let evs = vec![ev(0, "adm", "4624", "0x1", "10"), ev(1000, "adm", "4672", "0x1", ""), ev(600_000, "adm", "4634", "0x1", ""), ev(700_000, "adm", "4624", "0x2", "2")];
        let s = build_sessions(&evs, &flags, 1_300_000);
        assert_eq!(s.len(), 2);
        assert_eq!((s[1]["type"].as_str(), s[1]["admin_rights"].as_bool(), s[1]["minutes"].as_u64()), (Some("remote desktop"), Some(true), Some(10)));
        assert_eq!((s[0]["end"].is_null(), s[0]["minutes"].as_u64()), (true, Some(10)));
    }
}
