use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};


use crate::AppState;
use crate::jwt::auth;
use super::login::{default_permissions, is_safe_username, validate_password_strength};
use super::forgot::send_email;
use provigil_common::access::CLIENT_ROLES;

// ─────────────────────────────────────────────────────────────────────────────
// Inline permissions helper
// ─────────────────────────────────────────────────────────────────────────────

/// What is stored when an admin took every page away. An empty list would mean the role's defaults.
const NO_PAGES: &str = "none";

/// The permissions to store: the ones sent, else the defaults of the role.
fn permissions_from_payload(payload_perms: Option<&Value>, role: &str) -> String {
    let sent: Vec<&str> = match payload_perms {
        Some(Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str()).collect(),
        Some(Value::String(s)) => s.split(',').collect(),
        _ => return default_permissions(role).join(","),
    };
    let kept: Vec<&str> = sent
        .into_iter()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "-_:".contains(c)))
        .collect();
    if kept.is_empty() { NO_PAGES.into() } else { kept.join(",") }
}

/// Whether an admin may make someone a `role`. A client admin gives the client roles only: `admin`
/// is a platform admin to every server, and one client admin is made by the platform.
fn may_give(caller: &str, role: &str) -> bool {
    CLIENT_ROLES.contains(&role) || (caller == "super_admin" && ["tenant_admin", "super_admin", "default_user"].contains(&role))
}

/// Users a client admin manages: not the admins.
fn manageable(role: &str) -> bool {
    CLIENT_ROLES.contains(&role) || role == "default_user"
}

/// Signs a user out everywhere: their sign-ins carry the old role, pages and password.
async fn end_sessions(state: &AppState, tenant: &str, username: &str) {
    end_other_sessions(state, tenant, username, None).await
}

/// [`end_sessions`], except the one with the id `keep`.
pub(super) async fn end_other_sessions(state: &AppState, tenant: &str, username: &str, keep: Option<&str>) {
    use redis::AsyncCommands;
    let key = format!("provigil:user_sessions:{tenant}:{username}");
    let sessions: Vec<String> = match state.valkey.clone().smembers(&key).await {
        Ok(s) => s,
        Err(e) => return tracing::error!("'{username}' was changed but not signed out: {e}"),
    };
    for jti in sessions.into_iter().filter(|j| Some(j.as_str()) != keep) {
        if let Err(e) = crate::jwt::revoke_session(state, &jti).await {
            tracing::error!("'{username}' was changed, one sign-in was not ended: {e}");
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/auth/users/roles — the roles the caller may give and what each starts with
// ─────────────────────────────────────────────────────────────────────────────

pub async fn roles(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };
    if claims.role != "super_admin" && claims.role != "tenant_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }
    let roles: Vec<Value> = ["tenant_admin", "senior_analyst", "analyst", "viewer"]
        .iter()
        .filter(|r| may_give(&claims.role, r))
        .map(|r| json!({ "role": r, "permissions": default_permissions(r) }))
        .collect();
    (StatusCode::OK, Json(json!({ "status": "ok", "roles": roles }))).into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/auth/users
// ─────────────────────────────────────────────────────────────────────────────

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    let users = match claims.role.as_str() {
        "super_admin" => state.db.get_all_users().await,
        "tenant_admin" => state.db.get_users_by_tenant(&claims.tenant_id).await
            .map(|list| list.into_iter().filter(|u| {
                u.get("role").and_then(|r| r.as_str()) != Some("super_admin")
            }).collect()),
        _ => return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response(),
    };

    match users {
        Ok(mut list) => {
            match state.db.mfa_user_ids().await {
                Ok(on) => for u in &mut list {
                    u["mfa"] = json!(u["id"].as_str().is_some_and(|id| on.contains(id)));
                },
                Err(e) => tracing::warn!("users without their two-step sign-in state: {e}"),
            }
            (StatusCode::OK, Json(json!({ "status": "ok", "users": list }))).into_response()
        }
        Err(e) => {
            tracing::error!("get_users error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to fetch users" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/users
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateUserPayload {
    pub username:    String,
    pub password:    String,
    pub role:        String,
    pub tenant_id:   Option<String>,
    pub permissions: Option<Value>,
    pub gmail:       Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateUserPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    // Only super_admin and tenant_admin may create users
    if claims.role != "super_admin" && claims.role != "tenant_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let username  = payload.username.trim().to_string();
    let password  = payload.password.trim().to_string();
    let role      = payload.role.trim().to_string();
    let gmail     = payload.gmail.as_deref().unwrap_or("").trim().to_string();

    if !may_give(&claims.role, &role) {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "You cannot give this role" }))).into_response();
    }
    if !is_safe_username(&username) {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "A user name has letters, digits and . _ - @ only (128 at most)" }))).into_response();
    }

    // Determine tenant_id: super_admin can set any, tenant_admin is restricted to own
    let tenant_id = if claims.role == "super_admin" {
        payload.tenant_id.as_deref().unwrap_or("default").trim().to_string()
    } else {
        claims.tenant_id.clone()
    };

    if let Err(msg) = validate_password_strength(&password) {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": msg }))).into_response();
    }

    let permissions = permissions_from_payload(payload.permissions.as_ref(), &role);

    // Generate secret_code for tenant_admin (in own scope to avoid Send issues)
    let secret_code = if role == "tenant_admin" {
        use rand::Rng;
        let code: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(6)
            .map(char::from)
            .collect();
        code
    } else {
        String::new()
    };

    let hash = match bcrypt::hash(&password, bcrypt::DEFAULT_COST) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("bcrypt error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Internal error" }))).into_response();
        }
    };

    match state.db.create_user(&username, &hash, &role, &tenant_id, &permissions, &gmail, &secret_code).await {
        Ok(false) => (StatusCode::CONFLICT,
            Json(json!({ "status": "error", "message": "This user name is taken. Choose another one, for example the email address." }))).into_response(),
        Ok(true) => {
            if role == "tenant_admin" && !gmail.is_empty() {
                let db = state.db.clone();
                let to_email = gmail.clone();
                let username_clone = username.clone();
                let secret_code_clone = secret_code.clone();
                tokio::spawn(async move {
                    let subject = "Your NDR Tenant Admin Secret Code";
                    let body = format!("Hello {},\n\nYour secret code is: {}\n\nPLEASE DO NOT DELETE THIS MESSAGE.\nYou will need this secret code to reset your password if you ever forget it.\n\nThank you,\nNDR Security Team", username_clone, secret_code_clone);
                    if let Err(e) = send_email(&db, &to_email, subject, &body).await {
                        tracing::error!("Failed to send secret code email to {}: {}", to_email, e);
                    }
                });
            }
            (StatusCode::OK, Json(json!({ "status": "ok", "message": "User created" }))).into_response()
        },
        Err(e) => {
            tracing::error!("create_user error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to create user" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PUT /api/auth/users/:id
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct UpdateUserPayload {
    pub role:        Option<String>,
    pub tenant_id:   Option<String>,
    pub permissions: Option<Value>,
    pub active:      Option<bool>,
    pub password:    Option<String>,
}

pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<UpdateUserPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" && claims.role != "tenant_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    // Fetch existing user: what is not sent stays as it is
    let existing = match state.db.get_user_by_id(&id).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND,
            Json(json!({ "status": "error", "message": "User not found" }))).into_response(),
        Err(e) => {
            tracing::error!("get_user_by_id error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "DB error" }))).into_response();
        }
    };
    let (existing_username, existing_role, existing_tenant) = (existing.username, existing.role, existing.tenant_id);

    // Nobody edits their own account or a super_admin account through this route.
    if existing_username == claims.sub || existing_role == "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "This user cannot be edited here" }))).into_response();
    }

    // tenant_admin may only update users in own tenant
    if claims.role == "tenant_admin" && (existing_tenant != claims.tenant_id || !manageable(&existing_role)) {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let requested_role = payload.role.as_deref().unwrap_or(&existing_role);
    if requested_role != existing_role && !may_give(&claims.role, requested_role) {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Cannot assign that role" }))).into_response();
    }
    let role      = requested_role.to_string();
    // tenant_admin can never move a user to a different tenant, regardless of payload.
    let tenant_id = if claims.role == "tenant_admin" {
        existing_tenant.clone()
    } else {
        payload.tenant_id.as_deref().unwrap_or(&existing_tenant).to_string()
    };
    let active    = payload.active.unwrap_or(existing.active == 1);
    let permissions = if payload.permissions.is_none() && role == existing_role {
        existing.permissions
    } else {
        permissions_from_payload(payload.permissions.as_ref(), &role)
    };

    let hash = if let Some(pw) = payload.password.as_deref().filter(|p| !p.is_empty()) {
        if let Err(msg) = validate_password_strength(pw) {
            return (StatusCode::BAD_REQUEST,
                Json(json!({ "status": "error", "message": msg }))).into_response();
        }
        match bcrypt::hash(pw, bcrypt::DEFAULT_COST) {
            Ok(h) => Some(h),
            Err(e) => {
                tracing::error!("bcrypt error: {}", e);
                return (StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "status": "error", "message": "Internal error" }))).into_response();
            }
        }
    } else {
        None
    };

    match state.db.update_user_full(&id, &role, &tenant_id, &permissions, active, hash.as_deref()).await {
        Ok(()) => {
            end_sessions(&state, &existing_tenant, &existing_username).await;
            (StatusCode::OK, Json(json!({ "status": "ok", "message": "User updated" }))).into_response()
        }
        Err(e) => {
            tracing::error!("update_user_full error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update user" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/users/:id/status
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SetStatusPayload {
    pub active: bool,
}

pub async fn set_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<SetStatusPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" && claims.role != "tenant_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let (username, role, target_tenant) = match state.db.get_user_identity(&id).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND,
            Json(json!({ "status": "error", "message": "User not found" }))).into_response(),
        Err(e) => {
            tracing::error!("get_user_identity error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "DB error" }))).into_response();
        }
    };
    if username == claims.sub || role == "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "This user cannot be deactivated here" }))).into_response();
    }
    if claims.role == "tenant_admin" && (target_tenant != claims.tenant_id || !manageable(&role)) {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "You can only change your own organisation's users, not its admins" }))).into_response();
    }

    match state.db.set_user_active(&id, payload.active).await {
        Ok(()) => {
            if !payload.active {
                end_sessions(&state, &target_tenant, &username).await;
            }
            (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
        }
        Err(e) => {
            tracing::error!("set_user_active error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update status" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PUT /api/auth/users/:id/permissions
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SetPermissionsPayload {
    pub permissions: Value,
}

pub async fn set_permissions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<SetPermissionsPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    let target = match state.db.get_user_by_id(&id).await {
        Ok(Some(u))  => u,
        Ok(None)     => return (StatusCode::NOT_FOUND,
            Json(json!({ "status": "error", "message": "User not found" }))).into_response(),
        Err(e) => {
            tracing::error!("get_user_by_id error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "DB error" }))).into_response();
        }
    };

    if target.role == "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Super admin permissions cannot be changed here" }))).into_response();
    } else if claims.role == "tenant_admin" {
        if claims.tenant_id != target.tenant_id || !manageable(&target.role) {
            return (StatusCode::FORBIDDEN,
                Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
        }
    } else if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let permissions = permissions_from_payload(Some(&payload.permissions), &target.role);

    match state.db.update_user_permissions(&id, &permissions).await {
        Ok(()) => {
            end_sessions(&state, &target.tenant_id, &target.username).await;
            (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
        }
        Err(e) => {
            tracing::error!("update_user_permissions error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update permissions" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/users/:id/password
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ResetPasswordPayload {
    pub password: String,
}

pub async fn reset_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<ResetPasswordPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    let target = match state.db.get_user_by_id(&id).await {
        Ok(Some(u))  => u,
        Ok(None)     => return (StatusCode::NOT_FOUND,
            Json(json!({ "status": "error", "message": "User not found" }))).into_response(),
        Err(e) => {
            tracing::error!("get_user_by_id error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "DB error" }))).into_response();
        }
    };

    if target.role == "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Super admin password cannot be changed here" }))).into_response();
    } else if claims.role == "tenant_admin" {
        if claims.tenant_id != target.tenant_id || !manageable(&target.role) {
            return (StatusCode::FORBIDDEN,
                Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
        }
    } else if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let password = payload.password.trim();
    if let Err(msg) = validate_password_strength(password) {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": msg }))).into_response();
    }

    let hash = match bcrypt::hash(password, bcrypt::DEFAULT_COST) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("bcrypt error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Internal error" }))).into_response();
        }
    };

    match state.db.update_user_password(&id, &hash).await {
        Ok(()) => {
            end_sessions(&state, &target.tenant_id, &target.username).await;
            (StatusCode::OK, Json(json!({ "status": "ok", "message": "Password updated" }))).into_response()
        }
        Err(e) => {
            tracing::error!("update_user_password error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update password" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DELETE /api/auth/users/:id
// ─────────────────────────────────────────────────────────────────────────────

pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    let target = match state.db.get_user_identity(&id).await {
        Ok(Some(t))  => t,
        Ok(None)     => return (StatusCode::NOT_FOUND,
            Json(json!({ "status": "error", "message": "User not found" }))).into_response(),
        Err(e) => {
            tracing::error!("get_user_identity error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "DB error" }))).into_response();
        }
    };
    let (username, role, tenant_id) = target;

    if claims.role == "super_admin" {
        if username == claims.sub || role == "super_admin" {
            return (StatusCode::FORBIDDEN,
                Json(json!({ "status": "error", "message": "This user cannot be deleted here" }))).into_response();
        }
    } else if claims.role == "tenant_admin" {
        if tenant_id != claims.tenant_id || !manageable(&role) {
            return (StatusCode::FORBIDDEN,
                Json(json!({ "status": "error", "message": "Tenant admins can only delete tenant users" }))).into_response();
        }
    } else {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    match state.db.delete_user(&id).await {
        Ok(()) => {
            end_sessions(&state, &tenant_id, &username).await;
            if let Err(e) = state.db.set_mfa(&id, None).await {
                tracing::warn!("two-step secret of the deleted user '{username}' not removed: {e}");
            }
            (StatusCode::OK, Json(json!({ "status": "ok", "message": "User deleted" }))).into_response()
        }
        Err(e) => {
            tracing::error!("delete_user error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to delete user" }))).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_give_which_role() {
        for role in CLIENT_ROLES {
            assert!(may_give("tenant_admin", role) && may_give("super_admin", role) && manageable(role), "{role}");
        }
        for role in ["admin", "super_admin", "tenant_admin", "superadmin", "Admin", ""] {
            assert!(!may_give("tenant_admin", role) && !manageable(role), "{role}: never from a client admin");
        }
        assert!(may_give("super_admin", "tenant_admin") && !may_give("super_admin", "admin"), "the old name is not given any more");
    }

    #[test]
    fn permissions_to_store() {
        let store = |v: Value| permissions_from_payload(Some(&v), "viewer");
        assert_eq!(store(json!(["alerts:work", " rules:view ", "", "x' OR 1"])), "alerts:work,rules:view");
        assert_eq!(store(json!("alerts,soar:view")), "alerts,soar:view");
        assert_eq!(store(json!([])), "none", "every page taken away is not the role's defaults");
        assert!(permissions_from_payload(None, "viewer").contains("alerts:view"));
        assert!(permissions_from_payload(None, "analyst").contains("soar:work"));
        assert!(permissions_from_payload(None, "senior_analyst").split(',').any(|p| p == "siem-parsers"));
    }
}
