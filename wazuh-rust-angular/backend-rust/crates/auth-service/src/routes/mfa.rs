//! Two-step sign-in: the second step of the sign-in, and each user's own setup. Design and
//! reasons: specs/provigil-mfa.md.
//!
//! A wrong code or password is 400, never 401: the console signs the user out on a 401.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use provigil_common::secrets;
use redis::AsyncCommands;
use serde::Deserialize;
use serde_json::json;

use super::login::{get_client_ip, is_seed_password_hash, issue_full_token};
use crate::db::{Mfa, UserRow};
use crate::jwt::auth;
use crate::mfa::{self, Match};
use crate::AppState;

const MAX_TRIES: i64 = 5;
const LOCK_SECS: u64 = 900;
/// Between the password and the code.
const PENDING_SECS: u64 = 300;
/// Between the QR code and the first code.
const SETUP_SECS: u64 = 600;

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "status": "error", "message": message }))).into_response()
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!("two-step sign-in: {what}: {e}");
    fail(StatusCode::SERVICE_UNAVAILABLE, "Two-step sign-in cannot be checked right now. Try again shortly.")
}

// ── Shared checks ────────────────────────────────────────────────────────────

async fn take_try(state: &AppState, user_id: &str) -> Result<(), Response> {
    limit_tries(state, &format!("mfa_tries:{user_id}")).await
}

async fn clear_tries(state: &AppState, user_id: &str) {
    forget_tries(state, &format!("mfa_tries:{user_id}")).await
}

/// Counts a try BEFORE it is checked (parallel guesses cannot pass the limit); refuses past 5 in 15
/// minutes, and when the count cannot be kept. Also for the password change and forgotten passwords.
pub async fn limit_tries(state: &AppState, what: &str) -> Result<(), Response> {
    let key = format!("provigil:{what}");
    let n: redis::RedisResult<(i64,)> = redis::pipe()
        .atomic()
        .cmd("SET").arg(&key).arg(0).arg("EX").arg(LOCK_SECS).arg("NX").ignore()
        .cmd("INCR").arg(&key)
        .query_async(&mut state.valkey.clone())
        .await;
    match n {
        Ok((n,)) if n <= MAX_TRIES => Ok(()),
        Ok(_) => Err(fail(StatusCode::TOO_MANY_REQUESTS, "Too many tries. Try again in 15 minutes.")),
        Err(e) => Err(unavailable("tries", e)),
    }
}

pub async fn forget_tries(state: &AppState, what: &str) {
    let _: redis::RedisResult<()> = state.valkey.clone().del(format!("provigil:{what}")).await;
}

/// True the first time only: a code that was used (or seen on the way) does not work again.
async fn first_use(state: &AppState, user_id: &str, what: &str, secs: u64) -> Result<bool, Response> {
    let r: redis::RedisResult<Option<String>> = redis::cmd("SET")
        .arg(format!("provigil:mfa_used:{user_id}:{what}")).arg(1).arg("NX").arg("EX").arg(secs)
        .query_async(&mut state.valkey.clone())
        .await;
    r.map(|v| v.is_some()).map_err(|e| unavailable("used codes", e))
}

/// The code against `m`; a backup code is removed when used. Take a try first.
async fn check_code(state: &AppState, user_id: &str, m: &Mfa, code: &str) -> Result<(), Response> {
    let now = chrono::Utc::now().timestamp() as u64;
    let used = || fail(StatusCode::BAD_REQUEST, "This code was already used. Wait for the next one.");
    match mfa::check(&m.secret, &m.backup, code, now) {
        Ok(Some(Match::App(step))) => {
            // longer than the 90 seconds a code is good for
            if first_use(state, user_id, &step.to_string(), 180).await? { Ok(()) } else { Err(used()) }
        }
        Ok(Some(Match::Backup(i))) => {
            // one backup code at a time, so two sign-ins cannot write each other's code back
            if !first_use(state, user_id, "backup", 10).await? {
                return Err(used());
            }
            let mut left = m.clone();
            left.backup.remove(i);
            state.db.set_mfa(user_id, Some(&left)).await.map_err(|e| unavailable("backup codes", e))
        }
        Ok(None) => Err(fail(StatusCode::BAD_REQUEST, "Wrong code.")),
        Err(e) => Err(unavailable("check", e)),
    }
}

/// The signed-in user and their two-step sign-in (None: off).
async fn me(state: &AppState, headers: &HeaderMap) -> Result<(UserRow, Option<Mfa>), Response> {
    let claims = auth(headers, state).await.map_err(|e| e.into_response())?;
    let user = match state.db.get_user(&claims.sub, &claims.tenant_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return Err(fail(StatusCode::NOT_FOUND, "User not found")),
        Err(e) => return Err(unavailable("user", e)),
    };
    let m = state.db.get_mfa(&user.id).await.map_err(|e| unavailable("settings", e))?;
    Ok((user, m))
}

fn password_ok(user: &UserRow, password: &str) -> Result<(), Response> {
    match bcrypt::verify(password.trim(), &user.password_hash) {
        Ok(true) => Ok(()),
        Ok(false) => Err(fail(StatusCode::BAD_REQUEST, "Wrong password.")),
        Err(e) => Err(unavailable("password", e)),
    }
}

async fn log(state: &AppState, headers: &HeaderMap, by: &str, tenant: &str, path: &str, detail: &str) {
    state.db.log_activity(tenant, by, "change", path, 200, &get_client_ip(headers), detail).await;
}

// ── Sign-in ──────────────────────────────────────────────────────────────────

/// After a correct password: None when the user has no two-step sign-in, else the reply that asks
/// for the code.
pub async fn ask_for_code(state: &AppState, user_id: &str) -> Option<Response> {
    match state.db.get_mfa(user_id).await {
        Ok(None) => return None,
        Ok(Some(_)) => {}
        Err(e) => return Some(unavailable("settings", e)),
    }
    let session = uuid::Uuid::new_v4().to_string();
    let r: redis::RedisResult<()> = state.valkey.clone()
        .set_ex(format!("provigil:mfa_pending:{session}"), user_id, PENDING_SECS as _).await;
    Some(match r {
        Ok(()) => (StatusCode::ACCEPTED, Json(json!({ "status": "mfa_required", "mfa_session": session }))).into_response(),
        Err(e) => unavailable("session", e),
    })
}

#[derive(Deserialize)]
pub struct VerifyPayload {
    mfa_session: String,
    code: String,
}

/// POST /api/auth/mfa/verify: the second step of the sign-in (no token yet).
pub async fn verify(State(state): State<AppState>, headers: HeaderMap, Json(p): Json<VerifyPayload>) -> Response {
    let key = format!("provigil:mfa_pending:{}", p.mfa_session);
    let mut conn = state.valkey.clone();
    let expired = || fail(StatusCode::GONE, "This sign-in took too long. Enter your password again.");
    let user_id = match conn.get::<_, Option<String>>(&key).await {
        Ok(Some(id)) => id,
        Ok(None) => return expired(),
        Err(e) => return unavailable("session", e),
    };
    let user = match state.db.get_user_by_id(&user_id).await {
        Ok(Some(u)) if u.active == 1 => u,
        Ok(_) => return expired(),
        Err(e) => return unavailable("user", e),
    };
    let checked = async {
        take_try(&state, &user.id).await?;
        // turned off since the password (an admin's reset): start again
        let m = state.db.get_mfa(&user.id).await.map_err(|e| unavailable("settings", e))?.ok_or_else(expired)?;
        check_code(&state, &user.id, &m, &p.code).await
    }
    .await;
    let resp = match checked {
        Err(r) => r,
        Ok(()) => {
            clear_tries(&state, &user.id).await;
            let _: redis::RedisResult<()> = conn.del(&key).await;
            let _: redis::RedisResult<()> = conn.del(format!("provigil:login_attempts:{}", user.username)).await;
            issue_full_token(
                &state, &headers, &user.id, &user.username, &user.role, &user.tenant_id, &user.permissions,
                &user.gmail, &user.secret_code, is_seed_password_hash(&user.password_hash), None,
            ).await
        }
    };
    let status = resp.status();
    let (action, detail) = match status {
        StatusCode::OK => ("sign-in", "with a two-step code"),
        StatusCode::BAD_REQUEST => ("sign-in failed", "wrong two-step code"),
        StatusCode::TOO_MANY_REQUESTS => ("sign-in failed", "too many wrong two-step codes"),
        _ => ("sign-in failed", "two-step sign-in not finished"),
    };
    state.db.log_activity(&user.tenant_id, &user.username, action, "/api/auth/mfa/verify", status.as_u16(), &get_client_ip(&headers), detail).await;
    resp
}

// ── The user's own setup ─────────────────────────────────────────────────────

/// GET /api/auth/mfa/status
pub async fn status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match me(&state, &headers).await {
        Ok((_, m)) => Json(json!({ "status": "ok", "enabled": m.is_some(), "backup_left": m.map_or(0, |m| m.backup.len()) })).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct SetupPayload {
    password: String,
}

/// POST /api/auth/mfa/setup: a new secret as QR code; nothing changes until `enable`.
pub async fn setup(State(state): State<AppState>, headers: HeaderMap, Json(p): Json<SetupPayload>) -> Response {
    let run = async {
        let (user, m) = me(&state, &headers).await?;
        if m.is_some() {
            return Err(fail(StatusCode::CONFLICT, "Two-step sign-in is already on."));
        }
        if secrets::cipher().is_none() {
            tracing::error!("two-step sign-in: AGENT_KEYS_SECRET is not set for auth-service, secrets cannot be stored safely");
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "Two-step sign-in is not set up on this server (AGENT_KEYS_SECRET is missing)."));
        }
        take_try(&state, &user.id).await?;
        password_ok(&user, &p.password)?;
        clear_tries(&state, &user.id).await;
        let secret = mfa::new_secret();
        let qr = mfa::qr_png(&secret, &user.username).map_err(|e| unavailable("QR code", e))?;
        state.valkey.clone()
            .set_ex::<_, _, ()>(format!("provigil:mfa_setup:{}", user.id), secrets::seal(&secret), SETUP_SECS as _).await
            .map_err(|e| unavailable("setup", e))?;
        Ok(Json(json!({ "status": "ok", "secret": secret, "qr": qr })).into_response())
    };
    run.await.unwrap_or_else(|r| r)
}

#[derive(Deserialize)]
pub struct EnablePayload {
    code: String,
}

/// POST /api/auth/mfa/enable: the first code proves the app works; answers the backup codes, once.
pub async fn enable(State(state): State<AppState>, headers: HeaderMap, Json(p): Json<EnablePayload>) -> Response {
    let run = async {
        let (user, m) = me(&state, &headers).await?;
        if m.is_some() {
            return Err(fail(StatusCode::CONFLICT, "Two-step sign-in is already on."));
        }
        let key = format!("provigil:mfa_setup:{}", user.id);
        let sealed: Option<String> = state.valkey.clone().get(&key).await.map_err(|e| unavailable("setup", e))?;
        let secret = sealed.map(|s| secrets::open(&s)).filter(|s| !s.is_empty())
            .ok_or_else(|| fail(StatusCode::GONE, "The setup took too long. Start again."))?;
        take_try(&state, &user.id).await?;
        check_code(&state, &user.id, &Mfa { secret: secret.clone(), backup: vec![] }, &p.code).await?;
        clear_tries(&state, &user.id).await;
        let m = Mfa { secret, backup: mfa::new_backup_codes() };
        state.db.set_mfa(&user.id, Some(&m)).await.map_err(|e| unavailable("enable", e))?;
        let _: redis::RedisResult<()> = state.valkey.clone().del(&key).await;
        log(&state, &headers, &user.username, &user.tenant_id, "/api/auth/mfa/enable", "two-step sign-in turned on").await;
        Ok(Json(json!({ "status": "ok", "backup_codes": m.backup })).into_response())
    };
    run.await.unwrap_or_else(|r| r)
}

#[derive(Deserialize)]
pub struct DisablePayload {
    password: String,
    code: String,
}

/// POST /api/auth/mfa/disable: password and code, so an open browser alone cannot turn it off.
pub async fn disable(State(state): State<AppState>, headers: HeaderMap, Json(p): Json<DisablePayload>) -> Response {
    let run = async {
        let (user, m) = me(&state, &headers).await?;
        let Some(m) = m else { return Err(fail(StatusCode::CONFLICT, "Two-step sign-in is already off.")) };
        take_try(&state, &user.id).await?;
        password_ok(&user, &p.password)?;
        check_code(&state, &user.id, &m, &p.code).await?;
        clear_tries(&state, &user.id).await;
        state.db.set_mfa(&user.id, None).await.map_err(|e| unavailable("disable", e))?;
        log(&state, &headers, &user.username, &user.tenant_id, "/api/auth/mfa/disable", "two-step sign-in turned off").await;
        Ok(Json(json!({ "status": "ok" })).into_response())
    };
    run.await.unwrap_or_else(|r| r)
}

/// Who may turn off another user's two-step sign-in: a super admin anyone's, a client's admin that
/// of their own analysts (the password reset's rule, users.rs). Nobody their own: that is `disable`.
fn may_reset(claims: &provigil_common::Claims, target: &UserRow) -> bool {
    claims.sub != target.username
        && match claims.role.as_str() {
            "super_admin" => true,
            "tenant_admin" => claims.tenant_id == target.tenant_id && ["analyst", "senior_analyst", "viewer"].contains(&target.role.as_str()),
            _ => false,
        }
}

/// POST /api/auth/mfa/reset/:id: for a user who lost their phone and backup codes.
pub async fn reset(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let run = async {
        let claims = auth(&headers, &state).await.map_err(|e| e.into_response())?;
        let target = match state.db.get_user_by_id(&id).await {
            Ok(Some(u)) if may_reset(&claims, &u) => u,
            Ok(_) => return Err(fail(StatusCode::FORBIDDEN, "Not allowed for this user.")),
            Err(e) => return Err(unavailable("user", e)),
        };
        state.db.set_mfa(&target.id, None).await.map_err(|e| unavailable("reset", e))?;
        clear_tries(&state, &target.id).await;
        log(&state, &headers, &claims.sub, &target.tenant_id, "/api/auth/mfa/reset", &format!("two-step sign-in of '{}' turned off", target.username)).await;
        Ok(Json(json!({ "status": "ok" })).into_response())
    };
    run.await.unwrap_or_else(|r| r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_reset() {
        let by = |sub: &str, role: &str, tenant: &str| provigil_common::Claims {
            sub: sub.into(), role: role.into(), tenant_id: tenant.into(),
            permissions: vec![], features: vec![], sensor_ids: vec![], exp: 0, iat: 0, jti: String::new(),
        };
        let user = |name: &str, role: &str, tenant: &str| UserRow {
            id: "x".into(), username: name.into(), password_hash: String::new(), role: role.into(), tenant_id: tenant.into(),
            permissions: String::new(), active: 1, gmail: String::new(), secret_code: String::new(),
        };
        let (sa, ta) = (by("root", "super_admin", "default"), by("boss", "tenant_admin", "acm"));
        assert!(may_reset(&sa, &user("other", "super_admin", "default")));
        assert!(may_reset(&sa, &user("boss", "tenant_admin", "acm")));
        assert!(!may_reset(&sa, &user("root", "super_admin", "default")), "own");
        assert!(may_reset(&ta, &user("ann", "analyst", "acm")));
        assert!(!may_reset(&ta, &user("ann", "analyst", "other")), "another client");
        assert!(!may_reset(&ta, &user("boss2", "tenant_admin", "acm")));
        assert!(!may_reset(&ta, &user("root", "super_admin", "acm")));
        assert!(!may_reset(&by("ann", "analyst", "acm"), &user("bob", "analyst", "acm")));
    }
}
