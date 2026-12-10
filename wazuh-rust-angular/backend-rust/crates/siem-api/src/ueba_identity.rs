//! UEBA, identity part (specs/ueba.md, "Identity detections"), every hour with ueba.rs, for the
//! hour that just ended:
//!
//! - **930004 leaver activity**: a successful Windows logon (4624) by an account that Active
//!   Directory says is disabled (ad.rs), e.g. someone who left and whose sessions or cached
//!   credentials still work.
//! - **930005 privileged account on a new computer**: a privileged AD account's interactive or
//!   remote-desktop logon (types 2, 10) on a computer it has not logged on to in 30 days, once the
//!   account has 7 days of history.
//! - **930006 impossible travel**: two successful Microsoft 365 sign-ins of one user from places
//!   so far apart that the trip between them would need more than 900 km/h (and 500 km or more).
//!
//! `GET /api/v1/ueba/users?days=7`: users ranked by risk from their alerts, with reasons in plain
//! words (privileged and executive accounts weigh more).

use std::collections::HashMap;

use axum::extract::{Extension, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

const SPEED_KMH: f64 = 900.0;
const MIN_KM: f64 = 500.0;

pub(crate) fn person(u: &str) -> bool {
    !(u.is_empty() || u.ends_with('$') || ["system", "local service", "network service", "anonymous logon", "-"].contains(&u) || u.starts_with("dwm-") || u.starts_with("umfd-"))
}

/// Great-circle distance in km.
pub fn km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1, la2, lo2) = (a.0.to_radians(), a.1.to_radians(), b.0.to_radians(), b.1.to_radians());
    let h = ((la2 - la1) / 2.0).sin().powi(2) + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

/// A sign-in: (ms, lat, lon, ip, place).
pub type SignIn = (u64, f64, f64, String, String);

/// The consecutive sign-ins (time order) that need an impossible speed, the later one at or
/// after `from_ms`: (earlier, later, km, km/h).
pub fn impossible(s: &[SignIn], from_ms: u64) -> Vec<(usize, usize, f64, f64)> {
    s.windows(2)
        .enumerate()
        .filter(|(_, w)| w[1].0 >= from_ms)
        .filter_map(|(i, w)| {
            let d = km((w[0].1, w[0].2), (w[1].1, w[1].2));
            // at least a minute apart, so two sign-ins in the same second do not divide by zero
            let hours = (w[1].0.saturating_sub(w[0].0)).max(60_000) as f64 / 3_600_000.0;
            let v = d / hours;
            (d >= MIN_KM && v > SPEED_KMH).then_some((i, i + 1, d, v))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn alert(tenant: &str, rule: u32, level: u8, mitre: (&str, &str, &str), description: String, full_log: String, user: &str, agent: (&str, &str), src_ip: Option<String>, detail: Value) -> siem_core::Alert {
    let mut data: HashMap<String, Value> = HashMap::new();
    data.insert("ueba".into(), detail);
    let a = siem_core::Alert {
        id: uuid::Uuid::new_v4(),
        timestamp: chrono::Utc::now(),
        rule: siem_core::RuleAlertInfo {
            id: rule,
            level,
            description,
            groups: vec!["ueba".into(), "identity".into()],
            mitre: Some(siem_core::MitreAttack { id: mitre.0.into(), tactic: mitre.1.into(), technique: mitre.2.into() }),
        },
        agent: siem_core::AgentAlertInfo { id: if agent.0.is_empty() { "000".into() } else { agent.0.into() }, name: agent.1.into(), ip: String::new() },
        manager: None,
        decoder: None,
        full_log,
        decoded: siem_core::DecodedFields {
            decoder_name: "ueba".into(),
            src_ip,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            user: Some(user.to_string()),
            program_name: None,
            process_id: None,
            file_path: None,
            action: None,
            status: None,
            extra: HashMap::new(),
        },
        location: "ueba".into(),
        data,
    };
    crate::tenancy::tag_alert(a, tenant)
}

const LOGONS: &str = "SELECT timestamp, agent_id, JSONExtractString(raw_metadata, 'hostname') AS agent_name, JSONExtractString(raw_metadata, 'data_json') AS dj FROM siem_events \
     WHERE timestamp >= ? AND timestamp < ? AND position(raw_metadata, ?) > 0";
/// How a 4624 event's ID appears inside the stored metadata (escaped JSON in JSON), as ueba.rs.
fn id4624() -> String {
    "\"eventID\\\":\\\"4624\\\"".to_string()
}
const WIN_OK: &str = "JSONExtractString(dj, 'win', 'system', 'eventID') = '4624' AND JSONExtractString(dj, 'win', 'system', 'providerName') = 'Microsoft-Windows-Security-Auditing'";
const USER: &str = "lower(JSONExtractString(dj, 'win', 'eventdata', 'targetUserName'))";

/// The identity detections for the hour `current` (hours since 1970).
pub async fn check(state: &AppState, tenant: &str, current: i64) -> Vec<siem_core::Alert> {
    let (start, end) = ((current * 3_600_000) as u64, ((current + 1) * 3_600_000) as u64);
    let at = chrono::DateTime::from_timestamp(current * 3600, 0).map(|d| d.format("%Y-%m-%d %H:00 UTC").to_string()).unwrap_or_default();
    let db = state.db.tenant_client(tenant);
    let flags = crate::ad::user_flags(state, tenant).await;
    let mut out = Vec::new();

    if !flags.is_empty() {
        // 930004: a disabled account logged on
        let sql = format!("SELECT {USER} AS u, count() AS n, anyLast(agent_id), anyLast(agent_name) FROM ({LOGONS}) WHERE {WIN_OK} GROUP BY u");
        for (u, n, aid, aname) in db.query(&sql).bind(start).bind(end).bind(id4624()).fetch_all::<(String, u64, String, String)>().await.unwrap_or_default() {
            if person(&u) && flags.get(&u).is_some_and(|f| !f.2) {
                out.push(alert(tenant, 930004, 12, ("T1078", "Persistence", "Valid Accounts"),
                    format!("UEBA: disabled account {u} logged on"),
                    format!("Account {u} is disabled in Active Directory but logged on {n} time(s) on {aname} in the hour from {at}: a leaver's or a taken-over account, or a session that was never ended."),
                    &u, (&aid, &aname), None, json!({ "model": "leaver activity", "entity": u, "logons": n, "hour": at })));
            }
        }

        // 930005: a privileged account's first interactive / RDP logon on a computer in 30 days
        let admins: Vec<String> = flags.iter().filter(|(_, f)| f.0 && f.2).map(|(u, _)| u.clone()).collect();
        if !admins.is_empty() {
            let since = start.saturating_sub(30 * 86_400_000);
            // shortcut: scans 30 days of 4624 logons every hour; keep a first-seen table if that gets slow
            let sql = format!(
                "SELECT {USER} AS u, lower(JSONExtractString(dj, 'win', 'system', 'computer')) AS host, min(timestamp) AS first, anyLast(agent_id), anyLast(agent_name) \
                 FROM ({LOGONS}) WHERE {WIN_OK} AND JSONExtractString(dj, 'win', 'eventdata', 'logonType') IN ('2', '10') AND has(?, u) GROUP BY u, host"
            );
            let rows = db.query(&sql).bind(since).bind(end).bind(id4624()).bind(&admins).fetch_all::<(String, String, u64, String, String)>().await.unwrap_or_default();
            let mut first_any: HashMap<&str, u64> = HashMap::new();
            for r in &rows {
                let e = first_any.entry(r.0.as_str()).or_insert(u64::MAX);
                *e = (*e).min(r.2);
            }
            for (u, host, first, aid, aname) in &rows {
                let learned = first_any.get(u.as_str()).is_some_and(|f| *f + 7 * 86_400_000 <= start);
                if *first >= start && *first < end && learned {
                    out.push(alert(tenant, 930005, 10, ("T1078.002", "Privilege Escalation", "Valid Accounts: Domain Accounts"),
                        format!("UEBA: privileged account {u} logged on to a new computer"),
                        format!("Privileged account {u} logged on interactively or by remote desktop to {host} for the first time in 30 days (hour from {at}). Admin accounts used on ordinary computers leave their credentials there."),
                        u, (aid, aname), None, json!({ "model": "privileged account on a new computer", "entity": u, "computer": host, "hour": at })));
                }
            }
        }
    }

    // 930006: impossible travel between Microsoft 365 sign-ins
    let sql = "SELECT lower(JSONExtractString(dj, 'microsoft', 'userPrincipalName')) AS u, timestamp, \
         JSONExtractFloat(dj, 'microsoft', 'location', 'geoCoordinates', 'latitude') AS lat, JSONExtractFloat(dj, 'microsoft', 'location', 'geoCoordinates', 'longitude') AS lon, \
         JSONExtractString(dj, 'microsoft', 'ipAddress') AS ip, concat(JSONExtractString(dj, 'microsoft', 'location', 'city'), ', ', JSONExtractString(dj, 'microsoft', 'location', 'countryOrRegion')) AS place \
         FROM (SELECT timestamp, JSONExtractString(raw_metadata, 'data_json') AS dj FROM siem_events WHERE timestamp >= ? AND timestamp < ? AND position(raw_metadata, 'signinlogs') > 0) \
         WHERE u != '' AND JSONExtractInt(dj, 'microsoft', 'status', 'errorCode') = 0 AND NOT (lat = 0 AND lon = 0) ORDER BY u, timestamp";
    let rows = db.query(sql).bind(start.saturating_sub(86_400_000)).bind(end).fetch_all::<(String, u64, f64, f64, String, String)>().await.unwrap_or_default();
    let mut by: HashMap<String, Vec<SignIn>> = HashMap::new();
    for (u, t, la, lo, ip, place) in rows {
        by.entry(u).or_default().push((t, la, lo, ip, place));
    }
    for (u, s) in by {
        let priv_ = flags.get(&u).is_some_and(|f| f.0 || f.1);
        if let Some((i, j, d, v)) = impossible(&s, start).into_iter().next() {
            let (a, b) = (&s[i], &s[j]);
            let mins = (b.0.saturating_sub(a.0)) / 60_000;
            out.push(alert(tenant, 930006, if priv_ { 12 } else { 10 }, ("T1078.004", "Initial Access", "Valid Accounts: Cloud Accounts"),
                format!("UEBA: impossible travel for {u}"),
                format!("{u} signed in to Microsoft 365 from {} ({}) and {mins} minute(s) later from {} ({}), {d:.0} km apart: {v:.0} km/h. One of the two is likely someone else using the account.", a.4, a.3, b.4, b.3),
                &u, ("", "Microsoft 365"), Some(b.3.clone()), json!({ "model": "impossible travel", "entity": u, "km": d.round(), "kmh": v.round(), "from": a.3, "to": b.3, "hour": at })));
        }
    }
    out
}

#[derive(Deserialize)]
pub struct UsersQuery {
    days: Option<u32>,
}

/// One user's risk 0-100 from its alerts: each rule counts its level² × ln(1 + times), privileged
/// and executive accounts weigh 1.5× and 1.3×.
pub fn risk(rules: &[(String, u64, u8)], privileged: bool, executive: bool) -> f64 {
    let raw: f64 = rules.iter().map(|(_, n, l)| (*l as f64).powi(2) * (1.0 + *n as f64).ln()).sum();
    let w = if privileged { 1.5 } else { 1.0 } * if executive { 1.3 } else { 1.0 };
    (100.0 * (1.0 - (-raw * w / 300.0).exp())).round()
}

/// Each user's alert rules of the last days: (rule, times, highest level), by account name.
pub async fn alert_rules(state: &AppState, tenant: &str, days: u32) -> HashMap<String, Vec<(String, u64, u8)>> {
    alert_rules_or_err(state, tenant, days).await.unwrap_or_default()
}

async fn alert_rules_or_err(state: &AppState, tenant: &str, days: u32) -> Result<HashMap<String, Vec<(String, u64, u8)>>, String> {
    let since = (chrono::Utc::now().timestamp_millis().max(0) as u64).saturating_sub(days as u64 * 86_400_000);
    let rows = state.db.tenant_client(tenant)
        .query("SELECT lower(user) AS u, rule_description, count(), max(rule_level) FROM siem_alerts WHERE timestamp >= ? AND user != '' GROUP BY u, rule_description")
        .bind(since)
        .fetch_all::<(String, String, u64, u8)>()
        .await
        .map_err(|e| e.to_string())?;
    let mut by: HashMap<String, Vec<(String, u64, u8)>> = HashMap::new();
    for (u, d, n, l) in rows {
        // DOMAIN\user and user@domain count as the account name
        let name = u.rsplit('\\').next().unwrap_or(&u).to_string();
        if person(&name) {
            by.entry(name).or_default().push((d, n, l));
        }
    }
    Ok(by)
}

/// `GET /api/v1/ueba/users?days=7`: users with alerts, riskiest first (at most 200).
pub async fn get_users(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<UsersQuery>) -> Json<Value> {
    let tenant = ctx.scope();
    let days = q.days.unwrap_or(7).clamp(1, 90);
    let by = match alert_rules_or_err(&state, &tenant, days).await {
        Ok(b) => b,
        Err(e) => return Json(json!({ "status": "error", "message": e })),
    };
    let flags = crate::ad::user_flags(&state, &tenant).await;
    let mut users: Vec<Value> = by
        .into_iter()
        .map(|(u, mut rules)| {
            let f = flags.get(&u).or_else(|| flags.get(u.split('@').next().unwrap_or(""))).copied().unwrap_or((false, false, true));
            let score = risk(&rules, f.0, f.1);
            rules.sort_by(|a, b| (b.2, b.1).cmp(&(a.2, a.1)));
            let mut reasons: Vec<String> = rules.iter().take(3).map(|(d, n, l)| format!("{n} × {d} (level {l})")).collect();
            if f.0 { reasons.push("privileged account in Active Directory".into()); }
            if f.1 { reasons.push("executive (job title)".into()); }
            if !f.2 { reasons.push("disabled in Active Directory".into()); }
            json!({ "user": u, "risk": score, "alerts": rules.iter().map(|r| r.1).sum::<u64>(), "max_level": rules.iter().map(|r| r.2).max().unwrap_or(0),
                    "privileged": f.0, "executive": f.1, "enabled": f.2, "reasons": reasons })
        })
        .collect();
    users.sort_by(|a, b| b["risk"].as_f64().partial_cmp(&a["risk"].as_f64()).unwrap_or(std::cmp::Ordering::Equal));
    users.truncate(200);
    Json(json!({ "status": "ok", "days": days, "users": users }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impossible_travel() {
        let oslo = (59.91, 10.75);
        let sydney = (-33.87, 151.21);
        assert!((km(oslo, sydney) - 15_960.0).abs() < 100.0);
        let h = 3_600_000u64;
        let s: Vec<SignIn> = vec![
            (10 * h, oslo.0, oslo.1, "1.1.1.1".into(), "Oslo, NO".into()),
            (11 * h, sydney.0, sydney.1, "2.2.2.2".into(), "Sydney, AU".into()),
            (40 * h, oslo.0, oslo.1, "1.1.1.1".into(), "Oslo, NO".into()),
        ];
        let f = impossible(&s, 11 * h);
        assert_eq!(f.len(), 1, "Sydney 1 h after Oslo; Oslo again 29 h later is a possible flight");
        assert!(f[0].3 > 15_000.0);
        assert!(impossible(&s, 12 * h).is_empty(), "only pairs ending in the hour checked");
        // a short hop is never impossible, however fast
        let near = vec![(0, 59.91, 10.75, String::new(), String::new()), (60_000, 59.95, 10.80, String::new(), String::new())];
        assert!(impossible(&near, 0).is_empty());
    }

    #[test]
    fn risk_ranking() {
        let one = vec![("UEBA: impossible travel".to_string(), 1, 12u8)];
        let r = risk(&one, false, false);
        assert!(r > 25.0 && r < 35.0, "{r}");
        assert!(risk(&one, true, false) > r && risk(&one, true, true) > risk(&one, true, false));
        assert_eq!(risk(&[], true, true), 0.0);
        let many = vec![("a".to_string(), 500, 12u8), ("b".to_string(), 50, 15)];
        assert!(risk(&many, false, false) <= 100.0);
    }
}
