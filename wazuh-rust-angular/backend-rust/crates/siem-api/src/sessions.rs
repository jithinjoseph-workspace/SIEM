//! Active Sessions (tenant admin): who is signed in to the console, from where, with what.
//! * `GET /api/admin/active-sessions`: the client's live sessions with every detail known of
//!   them: address, place and network owner (local GeoLite2 files, nothing is sent outside),
//!   computer, browser, system, sign-in, last activity, expiry, and the account's last 30 days;
//! * `PUT /api/admin/site-location` `{ name, lat, lon }`: where the client's own network is, so
//!   sessions from private addresses can be placed on the map (nothing else can know it);
//! * `DELETE /api/admin/sessions/:username`: signs the user out everywhere;
//! * `DELETE /api/admin/sessions/:username/device` `{ "jti": … }`: ends one session.
//!
//! auth-service writes the sessions to Valkey (`login.rs`): `provigil:session:{jti}` is its own
//! copy and `ndr:session:{jti}` the one the engines check, so signing out deletes both.
//! A super admin's session is never shown to, or ended by, a client admin.

use std::collections::HashMap;
use std::net::IpAddr;

use axum::body::Body;
use axum::extract::{Extension, Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::db::DocTable;
use crate::tenancy::{self, AuthCtx};
use crate::AppState;

type Fields = HashMap<String, String>;

struct Session {
    jti: String,
    fields: Fields,
    expires_in: i64,
    /// "<unix seconds> <address>" of the console's last check (auth-service `/me`, every 30 s)
    seen: Option<String>,
}

#[derive(clickhouse::Row, Deserialize)]
struct LogRow {
    username: String,
    ip: String,
    sign_ins: u64,
    failed: u64,
    last_failed: i64,
    changes: u64,
    last_change: i64,
}

const SITE_DOC: &str = "site-location";

#[derive(Deserialize, Serialize)]
pub struct Site {
    name: String,
    lat: f64,
    lon: f64,
}

impl Site {
    fn valid(&self) -> bool {
        (1..=60).contains(&self.name.trim().chars().count()) && self.lat.abs() <= 90.0 && self.lon.abs() <= 180.0
    }
}

#[derive(Deserialize)]
pub struct OneSession {
    jti: String,
}

fn err(code: StatusCode, m: &str) -> Response {
    (code, Json(json!({ "status": "error", "message": m }))).into_response()
}

/// Whether the caller may see (and end) this session of `tenant`.
fn may_manage(ctx: &AuthCtx, tenant: &str, f: &Fields) -> bool {
    let super_session = f.get("role").is_some_and(|r| r == "super_admin" || r == "admin");
    f.get("tenant_id").is_some_and(|t| tenancy::normalize_tenant(t) == tenant) && (ctx.is_super() || !super_session)
}

fn ip_kind(ip: &str) -> &'static str {
    match ip.parse::<IpAddr>() {
        Err(_) => "unknown",
        Ok(a) if a.is_loopback() => "server",
        Ok(a) if provigil_common::soar::is_public(a) => "public",
        Ok(_) => "private",
    }
}

/// Browser with its version, and the operating system, from the browser's own description.
fn browser_and_system(ua: &str) -> (String, String) {
    let version = |mark: &str| {
        ua.split_once(mark).map(|(_, r)| r.split(|c: char| !c.is_ascii_digit() && c != '.').next().unwrap_or("").trim_end_matches(".0").to_string())
    };
    // Edge and Opera also say "Chrome/", and Chrome also says "Safari/"
    let browser = [("Edge", "Edg/"), ("Opera", "OPR/"), ("Firefox", "Firefox/"), ("Chrome", "Chrome/"), ("Safari", "Version/")]
        .iter()
        .find_map(|(name, mark)| version(mark).map(|v| format!("{name} {}", v.trim_end_matches(".0").trim_end_matches(".0"))))
        .unwrap_or_default();
    let system = if ua.contains("Windows NT 10.0") {
        "Windows 10 or 11".into() // browsers report both the same way
    } else if ua.contains("Windows") {
        "Windows (old version)".into()
    } else if let Some(v) = version("Android ") {
        format!("Android {v}")
    } else if ua.contains("iPhone") {
        "iPhone".into()
    } else if ua.contains("iPad") {
        "iPad".into()
    } else if ua.contains("Mac OS X") {
        "macOS".into()
    } else if ua.contains("Linux") {
        "Linux".into()
    } else {
        String::new()
    };
    (browser, system)
}

/// The live sessions of a tenant the caller may manage; ids of ended ones are cleaned up.
async fn live(c: &mut ConnectionManager, ctx: &AuthCtx, tenant: &str) -> redis::RedisResult<Vec<Session>> {
    let set = format!("provigil:tenant_sessions:{tenant}");
    let ids: Vec<String> = redis::cmd("SMEMBERS").arg(&set).query_async(c).await?;
    let mut out = Vec::new();
    for jti in ids {
        let key = format!("provigil:session:{jti}");
        let (fields, expires_in, seen): (Fields, i64, Option<String>) = redis::pipe()
            .cmd("HGETALL").arg(&key)
            .cmd("TTL").arg(&key)
            .cmd("GET").arg(format!("provigil:session_seen:{jti}"))
            .query_async(c)
            .await?;
        if fields.is_empty() {
            let _: redis::RedisResult<i64> = redis::cmd("SREM").arg(&set).arg(&jti).query_async(c).await;
        } else if may_manage(ctx, tenant, &fields) {
            out.push(Session { jti, fields, expires_in, seen });
        }
    }
    Ok(out)
}

/// Ends the sessions of `username` (only `jti` when given); how many were ended.
async fn end(c: &mut ConnectionManager, ctx: &AuthCtx, tenant: &str, username: &str, jti: Option<&str>) -> redis::RedisResult<usize> {
    let mut n = 0;
    for s in live(c, ctx, tenant).await? {
        if s.fields.get("username").map(String::as_str) != Some(username) || jti.is_some_and(|j| j != s.jti) {
            continue;
        }
        let id = &s.jti;
        let mut p = redis::pipe();
        p.cmd("DEL").arg(format!("provigil:session:{id}")).arg(format!("ndr:session:{id}")).arg(format!("provigil:session_seen:{id}")).ignore();
        for ns in ["provigil", "ndr"] {
            p.cmd("SREM").arg(format!("{ns}:tenant_sessions:{tenant}")).arg(id).ignore();
            p.cmd("SREM").arg(format!("{ns}:user_sessions:{tenant}:{username}")).arg(id).ignore();
        }
        p.query_async::<_, ()>(c).await?;
        n += 1;
    }
    Ok(n)
}

/// `GET /api/admin/active-sessions`
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, req: Request<Body>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let own = tenancy::extract_token(&req, false)
        .and_then(|t| provigil_common::validate_jwt(&t, tenancy::jwt_secret()).ok())
        .map(|c| c.jti);
    let Some(mut c) = tenancy::valkey() else { return err(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable") };
    let sessions = match live(&mut c, &ctx, &tenant).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("active sessions: {e}");
            return err(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable");
        }
    };

    // The details around a session; the list is still useful when one of these cannot be read
    let emails: HashMap<String, String> = state.db.main()
        .query("SELECT username, gmail FROM users FINAL WHERE tenant_id = ?")
        .bind(&tenant).fetch_all::<(String, String)>().await
        .unwrap_or_else(|e| { tracing::warn!("active sessions, users: {e}"); vec![] })
        .into_iter().collect();
    let log = state.db.main()
        .query("SELECT username, ip, countIf(action = 'sign-in') AS sign_ins, countIf(action = 'sign-in failed') AS failed, \
                       toInt64(toUnixTimestamp(maxIf(ts, action = 'sign-in failed'))) AS last_failed, \
                       countIf(action IN ('change', 'create / run', 'delete')) AS changes, \
                       toInt64(toUnixTimestamp(maxIf(ts, action IN ('change', 'create / run', 'delete')))) AS last_change \
                FROM activity_log WHERE tenant_id = ? AND ts >= now() - INTERVAL 30 DAY GROUP BY username, ip")
        .bind(&tenant).fetch_all::<LogRow>().await
        .unwrap_or_else(|e| { tracing::warn!("active sessions, activity: {e}"); vec![] });
    let computers: HashMap<String, String> = state.db.fetch_agents(&tenant).await.unwrap_or_default()
        .into_iter().map(|a| (a.ip, a.name)).collect();

    let site: Option<Site> = state.db.doc(&tenant, DocTable::AnalystState, SITE_DOC).await
        .unwrap_or_else(|e| { tracing::warn!("active sessions, site: {e}"); None })
        .and_then(|d| serde_json::from_str(&d).ok());

    let mut rows: Vec<Value> = sessions.iter().map(|s| {
        let f = |k: &str| s.fields.get(k).map(String::as_str).unwrap_or("");
        let (seen_at, seen_ip) = s.seen.as_deref().and_then(|v| v.split_once(' ')).unwrap_or(("", ""));
        // the address of now: a laptop may have moved to another network since it signed in
        let ip = if ip_kind(seen_ip) != "unknown" { seen_ip } else { f("ip") };
        let (browser, system) = browser_and_system(f("user_agent"));
        let user = || log.iter().filter(|r| r.username == f("username"));
        json!({
            "jti": s.jti, "current": own.as_deref() == Some(s.jti.as_str()),
            "username": f("username"), "role": f("role"), "email": emails.get(f("username")).cloned().unwrap_or_default(),
            "ip": ip, "ip_kind": ip_kind(ip), "sign_in_ip": f("ip"), "location": crate::geomap::describe(ip),
            "computer": computers.get(ip).filter(|_| ip_kind(ip) == "private"),
            "device": f("device"), "browser": browser, "system": system, "user_agent": f("user_agent"),
            // sessions from before `signed_in_at` was stored have only the last renewal
            "login_time": if f("signed_in_at").is_empty() { f("login_time") } else { f("signed_in_at") },
            "last_seen": seen_at.parse::<i64>().ok(), "expires_in": s.expires_in.max(0),
            "sign_ins_from_ip": user().filter(|r| r.ip == ip).map(|r| r.sign_ins).sum::<u64>(),
            "sign_ins_30d": user().map(|r| r.sign_ins).sum::<u64>(),
            "failed_30d": user().map(|r| r.failed).sum::<u64>(),
            "last_failed": user().map(|r| r.last_failed).max().filter(|t| *t > 0),
            "changes_30d": user().map(|r| r.changes).sum::<u64>(),
            "last_change": user().map(|r| r.last_change).max().filter(|t| *t > 0),
        })
    }).collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r["login_time"].as_str().and_then(|t| t.parse::<i64>().ok()).unwrap_or(0)));
    Json(json!({ "status": "ok", "sessions": rows, "site": site })).into_response()
}

/// `PUT /api/admin/site-location`
pub async fn put_site(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(mut s): Json<Site>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    if !s.valid() {
        return err(StatusCode::BAD_REQUEST, "Give the site a name (up to 60 characters) and a place on the map");
    }
    s.name = s.name.trim().to_string();
    match state.db.put_doc(&tenant, DocTable::AnalystState, SITE_DOC, &json!(s).to_string()).await {
        Ok(()) => Json(json!({ "status": "ok", "site": s })).into_response(),
        Err(e) => {
            tracing::warn!("site location: {e}");
            err(StatusCode::SERVICE_UNAVAILABLE, "The site location could not be saved")
        }
    }
}

async fn sign_out(ctx: AuthCtx, username: String, jti: Option<String>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let Some(mut c) = tenancy::valkey() else { return err(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable") };
    match end(&mut c, &ctx, &tenant, &username, jti.as_deref()).await {
        Ok(n) => {
            tracing::info!("{} signed out {username} ({tenant}): {n} session(s)", ctx.username);
            Json(json!({ "status": "ok", "sessions_terminated": n })).into_response()
        }
        Err(e) => {
            tracing::warn!("sign out {username}: {e}");
            err(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable")
        }
    }
}

/// `DELETE /api/admin/sessions/:username`
pub async fn sign_out_user(Extension(ctx): Extension<AuthCtx>, Path(username): Path<String>) -> Response {
    sign_out(ctx, username, None).await
}

/// `DELETE /api/admin/sessions/:username/device`
pub async fn sign_out_one(Extension(ctx): Extension<AuthCtx>, Path(username): Path<String>, Json(b): Json<OneSession>) -> Response {
    sign_out(ctx, username, Some(b.jti)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(role: &str, tenant: &str) -> AuthCtx {
        AuthCtx { username: "boss".into(), role: role.into(), tenant_id: tenant.into(), permissions: vec![], features: vec![], requested_tenant: None }
    }

    #[test]
    fn a_client_admin_manages_only_the_own_clients_sessions() {
        let s = |role: &str, t: &str| Fields::from([("role".into(), role.into()), ("tenant_id".into(), t.into())]);
        let admin = who("tenant_admin", "acm");
        assert!(may_manage(&admin, "acm", &s("analyst", "acm")));
        assert!(!may_manage(&admin, "acm", &s("analyst", "other")));
        assert!(!may_manage(&admin, "acm", &s("super_admin", "acm")));
        assert!(!may_manage(&admin, "acm", &s("admin", "acm")));
        assert!(may_manage(&who("super_admin", "default"), "acm", &s("super_admin", "acm")));
        assert!(!may_manage(&admin, "acm", &Fields::new()));
    }

    #[test]
    fn a_site_needs_a_name_and_a_real_place() {
        let ok = |name: &str, lat, lon| Site { name: name.into(), lat, lon }.valid();
        assert!(ok("Dubai office", 25.2, 55.3));
        assert!(!ok("  ", 25.2, 55.3) && !ok(&"x".repeat(61), 1.0, 1.0) && !ok("x", 91.0, 0.0) && !ok("x", 0.0, -181.0) && !ok("x", f64::NAN, 0.0));
    }

    #[test]
    fn addresses_and_browsers_are_named() {
        assert_eq!(["127.0.0.1", "::1", "192.168.1.5", "8.8.8.8", "unknown", ""].map(ip_kind), ["server", "server", "private", "public", "unknown", "unknown"]);
        let b = |ua: &str| { let (b, s) = browser_and_system(ua); format!("{b}|{s}") };
        assert_eq!(b("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"), "Chrome 142|Windows 10 or 11");
        assert_eq!(b("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.3595.53"), "Edge 142.0.3595.53|Windows 10 or 11");
        assert_eq!(b("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"), "Chrome 140|Android 14");
        assert_eq!(b("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"), "Safari 18.1|macOS");
        assert_eq!(b(""), "|");
    }

    /// Needs the running Valkey; uses a client of its own.
    #[tokio::test]
    #[ignore]
    async fn signing_out_ends_the_session_for_every_server() {
        tenancy::init_valkey().await.unwrap();
        let mut c = tenancy::valkey().unwrap();
        let t = format!("sesstest{}", std::process::id());
        for (jti, user, role) in [("a1", "ann", "analyst"), ("a2", "ann", "analyst"), ("b1", "bob", "analyst"), ("s1", "ann", "super_admin")] {
            let id = format!("{t}-{jti}");
            let mut p = redis::pipe();
            for ns in ["provigil", "ndr"] {
                let key = format!("{ns}:session:{id}");
                p.cmd("HSET").arg(&key).arg(&["username", user, "role", role, "tenant_id", &t]).ignore();
                p.cmd("EXPIRE").arg(&key).arg(120).ignore();
                for set in [format!("{ns}:tenant_sessions:{t}"), format!("{ns}:user_sessions:{t}:{user}")] {
                    p.cmd("SADD").arg(&set).arg(&id).ignore();
                    p.cmd("EXPIRE").arg(&set).arg(120).ignore();
                }
            }
            p.query_async::<_, ()>(&mut c).await.unwrap();
        }
        let _: i64 = redis::cmd("SADD").arg(format!("provigil:tenant_sessions:{t}")).arg("ended").query_async(&mut c).await.unwrap();
        let admin = who("tenant_admin", &t);
        assert_eq!(live(&mut c, &admin, &t).await.unwrap().len(), 3); // not the super admin's, not the ended one
        let exists = |ns: &str, j: &str| redis::cmd("EXISTS").arg(format!("{ns}:session:{t}-{j}")).to_owned();
        assert_eq!(end(&mut c, &admin, &t, "ann", Some(&format!("{t}-a1"))).await.unwrap(), 1);
        assert_eq!(end(&mut c, &admin, &t, "ann", Some(&format!("{t}-b1"))).await.unwrap(), 0); // another user's
        assert_eq!(end(&mut c, &admin, &t, "ann", None).await.unwrap(), 1);
        for (j, left) in [("a1", 0i64), ("a2", 0), ("b1", 1), ("s1", 1)] {
            for ns in ["provigil", "ndr"] {
                assert_eq!(exists(ns, j).query_async::<_, i64>(&mut c).await.unwrap(), left, "{ns} {j}");
            }
        }
        let ids: Vec<String> = redis::cmd("SMEMBERS").arg(format!("ndr:user_sessions:{t}:ann")).query_async(&mut c).await.unwrap();
        assert_eq!(ids, [format!("{t}-s1")]);
    }
}
