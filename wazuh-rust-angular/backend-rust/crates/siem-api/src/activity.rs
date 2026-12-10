//! Activity log and access reports (specs/access-reports.md).
//! * Every console change (any call but GET / HEAD / OPTIONS), every refused call and every
//!   download goes to `activity_log` in the platform database; auth-service writes the sign-ins
//!   to the same table. Kept 13 months.
//! * Reports for a client admin (their own client; a super admin picks one):
//!   `GET /api/v1/audit/activity?hours=&user=&action=` (the log),
//!   `GET /api/v1/audit/user-activity?days=` (per user: sign-ins, failures, changes, refusals),
//!   `GET /api/v1/audit/entitlements` (every user's role, pages, status, last sign-in, and
//!   flags: admin, dormant, never signed in, disabled). Each takes `format=csv`.

use std::collections::HashMap;

use axum::extract::{Extension, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::tenancy::{self, AuthCtx};
use crate::AppState;

/// Same table as auth-service `db.rs` ACTIVITY_DDL.
pub const DDL: &str = "CREATE TABLE IF NOT EXISTS activity_log (ts DateTime64(3), tenant_id LowCardinality(String), username String, role LowCardinality(String), action LowCardinality(String), method LowCardinality(String), path String, status UInt16, ip String, detail String) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (tenant_id, ts) TTL toDateTime(ts) + INTERVAL 400 DAY";
const DORMANT_DAYS: i64 = 90;

/// What a call counts as in the log, or `None` for reads that aren't logged.
pub(crate) fn action_of(method: &Method, path: &str, status: u16) -> Option<&'static str> {
    if status == 401 || status == 403 {
        return Some("refused");
    }
    let download = ["/pdf", "/export", "/download", "/pcap", "/csv"].iter().any(|x| path.contains(x));
    match *method {
        Method::GET | Method::HEAD | Method::OPTIONS => download.then_some("download"),
        Method::DELETE => Some("delete"),
        Method::POST => Some("create / run"),
        _ => Some("change"),
    }
}

/// Logs one call (in the background; ClickHouse batches the rows).
pub fn record(state: &AppState, ctx: &AuthCtx, method: &Method, path: &str, status: u16, headers: &HeaderMap) {
    let Some(action) = action_of(method, path, status) else { return };
    let ip = headers.get("x-forwarded-for").or_else(|| headers.get("x-real-ip"))
        .and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()).unwrap_or("").trim().to_string();
    let (client, tenant, user, role, method, path) =
        (state.db.main().clone(), ctx.scope(), ctx.username.clone(), ctx.role.clone(), method.to_string(), path.chars().take(300).collect::<String>());
    tokio::spawn(async move {
        let r = client
            .query("INSERT INTO activity_log (ts, tenant_id, username, role, action, method, path, status, ip, detail) \
                    SETTINGS async_insert = 1, wait_for_async_insert = 0 VALUES (now64(3), ?, ?, ?, ?, ?, ?, ?, ?, '')")
            .bind(tenant).bind(user).bind(role).bind(action).bind(method).bind(path).bind(status).bind(ip)
            .execute().await;
        if let Err(e) = r {
            tracing::debug!("activity log: {e}");
        }
    });
}

#[derive(clickhouse::Row, Deserialize, Serialize)]
pub struct Entry {
    at: String,
    username: String,
    role: String,
    action: String,
    method: String,
    path: String,
    status: u16,
    ip: String,
    detail: String,
}

#[derive(clickhouse::Row, Deserialize, Serialize, Default, Clone)]
pub struct UserActivity {
    username: String,
    sign_ins: u64,
    failed_sign_ins: u64,
    changes: u64,
    downloads: u64,
    refused: u64,
    last_seen: String,
    last_ip: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct UserRow {
    username: String,
    role: String,
    permissions: String,
    active: u8,
    created_at: String,
    last_login: String,
    has_email: u8,
}

#[derive(Serialize)]
pub struct Entitlement {
    username: String,
    role: String,
    pages: Vec<String>,
    active: bool,
    created: String,
    last_sign_in: String,
    flags: Vec<&'static str>,
    changes_90d: u64,
}

#[derive(Deserialize)]
pub struct Q {
    hours: Option<u32>,
    days: Option<u32>,
    user: Option<String>,
    action: Option<String>,
    format: Option<String>,
}

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

fn csv_cell(s: &str) -> String {
    // a leading = + - @ would run as a formula in a spreadsheet
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

/// Rows (as JSON objects) → CSV with the given columns.
pub(crate) fn to_csv<T: Serialize>(rows: &[T], cols: &[&str]) -> String {
    let mut out = cols.join(",") + "\n";
    for r in rows {
        let v = serde_json::to_value(r).unwrap_or_default();
        let line: Vec<String> = cols.iter().map(|c| match &v[*c] {
            serde_json::Value::String(s) => csv_cell(s),
            serde_json::Value::Array(a) => csv_cell(&a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("; ")),
            serde_json::Value::Null => String::new(),
            x => x.to_string(),
        }).collect();
        out += &(line.join(",") + "\n");
    }
    out
}

fn reply<T: Serialize>(format: &Option<String>, name: &str, rows: Vec<T>, cols: &[&str]) -> Response {
    if format.as_deref() == Some("csv") {
        return (
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}.csv\""))],
            to_csv(&rows, cols),
        ).into_response();
    }
    Json(json!({ "status": "ok", "rows": rows })).into_response()
}

/// `GET /api/v1/audit/activity`
pub async fn activity(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<Q>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let hours = q.hours.unwrap_or(168).clamp(1, 400 * 24);
    let mut sql = format!("SELECT toString(ts) AS at, username, role, action, method, path, status, ip, detail FROM activity_log \
                           WHERE tenant_id = ? AND ts > now() - INTERVAL {hours} HOUR");
    let user = q.user.clone().unwrap_or_default();
    let action = q.action.clone().unwrap_or_default();
    if !user.is_empty() { sql += " AND username = ?"; }
    if !action.is_empty() { sql += " AND action = ?"; }
    sql += " ORDER BY ts DESC LIMIT 20000";
    let mut query = state.db.main().query(&sql).bind(&tenant);
    if !user.is_empty() { query = query.bind(&user); }
    if !action.is_empty() { query = query.bind(&action); }
    match query.fetch_all::<Entry>().await {
        Ok(rows) => reply(&q.format, "activity-log", rows, &["at", "username", "role", "action", "method", "path", "status", "ip", "detail"]),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

async fn user_activity_rows(state: &AppState, tenant: &str, days: u32) -> Result<Vec<UserActivity>, String> {
    state.db.main().query(&format!(
        "SELECT username, countIf(action = 'sign-in') AS sign_ins, countIf(action = 'sign-in failed') AS failed_sign_ins, \
                countIf(action IN ('change', 'create / run', 'delete')) AS changes, countIf(action = 'download') AS downloads, \
                countIf(action = 'refused') AS refused, toString(max(ts)) AS last_seen, argMax(ip, ts) AS last_ip \
         FROM activity_log WHERE tenant_id = ? AND ts > now() - INTERVAL {days} DAY GROUP BY username ORDER BY username"))
        .bind(tenant).fetch_all::<UserActivity>().await.map_err(|e| e.to_string())
}

/// `GET /api/v1/audit/user-activity`
pub async fn user_activity(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<Q>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    match user_activity_rows(&state, &tenant, q.days.unwrap_or(30).clamp(1, 400)).await {
        Ok(rows) => reply(&q.format, "user-activity", rows, &["username", "sign_ins", "failed_sign_ins", "changes", "downloads", "refused", "last_seen", "last_ip"]),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// The access-review flags of one user.
pub(crate) fn flags(role: &str, active: bool, has_email: bool, last_sign_in: Option<chrono::NaiveDateTime>, now: chrono::NaiveDateTime) -> Vec<&'static str> {
    let mut f = Vec::new();
    if role.contains("admin") { f.push("admin"); }
    if !active { f.push("disabled"); }
    match last_sign_in {
        None => f.push("never signed in"),
        Some(t) if active && (now - t).num_days() >= DORMANT_DAYS => f.push("dormant"),
        _ => {}
    }
    if !has_email { f.push("no recovery e-mail"); }
    f
}

/// `GET /api/v1/audit/entitlements`
pub async fn entitlements(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<Q>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    // auth-service's users table (same database); passwords and secrets are not read
    let users = state.db.main().query(
        "SELECT username, role, permissions, active, toString(created_at) AS created_at, toString(last_login) AS last_login, \
                toUInt8(coalesce(gmail, '') != '') AS has_email \
         FROM users FINAL WHERE tenant_id = ? AND role != 'super_admin' ORDER BY username")
        .bind(&tenant).fetch_all::<UserRow>().await;
    let users = match users {
        Ok(u) => u,
        Err(e) => return err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    };
    // last_login defaults to the creation time, so the log's sign-ins are the better source
    let seen: HashMap<String, UserActivity> = user_activity_rows(&state, &tenant, 400).await.unwrap_or_default()
        .into_iter().map(|u| (u.username.clone(), u)).collect();
    let changes: HashMap<String, u64> = user_activity_rows(&state, &tenant, 90).await.unwrap_or_default()
        .into_iter().map(|u| (u.username, u.changes)).collect();
    let now = chrono::Utc::now().naive_utc();
    let parse = |s: &str| chrono::NaiveDateTime::parse_from_str(s.get(..19).unwrap_or(s), "%Y-%m-%d %H:%M:%S").ok();
    let rows: Vec<Entitlement> = users.into_iter().map(|u| {
        let a = seen.get(&u.username);
        let logged = a.filter(|a| a.sign_ins > 0).and_then(|a| parse(&a.last_seen));
        let last = logged.or_else(|| parse(&u.last_login).filter(|t| u.last_login != u.created_at && t.and_utc().timestamp() > 0));
        let admin_role = u.role == "tenant_admin";
        let pages: Vec<String> = if admin_role {
            vec!["all pages".into()]
        } else {
            // stored as "a,b,c" (older rows: a JSON list)
            serde_json::from_str::<Vec<String>>(&u.permissions).unwrap_or_else(|_| {
                u.permissions.split(',').map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect()
            })
        };
        Entitlement {
            flags: flags(&u.role, u.active != 0, u.has_email != 0, last, now),
            last_sign_in: last.map(|t| t.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default(),
            changes_90d: changes.get(&u.username).copied().unwrap_or(0),
            username: u.username, role: u.role, pages, active: u.active != 0, created: u.created_at,
        }
    }).collect();
    reply(&q.format, "entitlements", rows, &["username", "role", "active", "pages", "created", "last_sign_in", "changes_90d", "flags"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_and_flags() {
        assert_eq!(action_of(&Method::GET, "/api/v1/alerts", 200), None);
        assert_eq!(action_of(&Method::GET, "/api/v1/reports/pdf", 200), Some("download"));
        assert_eq!(action_of(&Method::GET, "/api/v1/alerts", 403), Some("refused"));
        assert_eq!(action_of(&Method::PUT, "/api/v1/dashboards/x", 200), Some("change"));
        let now = chrono::NaiveDate::from_ymd_opt(2026, 12, 9).unwrap().and_hms_opt(0, 0, 0).unwrap();
        let old = now - chrono::Duration::days(120);
        assert_eq!(flags("tenant_admin", true, true, Some(old), now), vec!["admin", "dormant"]);
        assert_eq!(flags("analyst", false, false, None, now), vec!["disabled", "never signed in", "no recovery e-mail"]);
        assert!(flags("analyst", true, true, Some(now), now).is_empty());
        let csv = to_csv(&[json!({"a": "=cmd|x", "b": ["p1", "p2"], "c": 3})], &["a", "b", "c"]);
        assert_eq!(csv, "a,b,c\n'=cmd|x,p1; p2,3\n");
    }
}
