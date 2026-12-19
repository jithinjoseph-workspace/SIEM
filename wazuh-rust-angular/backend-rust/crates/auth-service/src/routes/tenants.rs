use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;


use crate::AppState;
use crate::jwt::auth;

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/auth/tenants
// ─────────────────────────────────────────────────────────────────────────────

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" && claims.role != "tenant_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    // A tenant_admin only ever sees their own tenant — otherwise this endpoint
    // leaks every other tenant's id/name/features to them (enumeration).
    let result = if claims.role == "super_admin" {
        state.db.get_all_tenants().await
    } else {
        state.db.get_tenant_by_id(&claims.tenant_id).await
    };

    match result {
        Ok(tenants) => (StatusCode::OK, Json(json!({ "status": "ok", "tenants": tenants }))).into_response(),
        Err(e) => {
            tracing::error!("get_all_tenants error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to fetch tenants" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/tenants
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateTenantPayload {
    pub name: String,
    pub id:   Option<String>,
}

/// Convert any string to a URL-safe slug: lowercase, hyphens only, no leading/trailing hyphens.
fn slugify(s: &str) -> String {
    let slug = s.to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let slug = slug.trim_matches('-').to_string();
    // Collapse consecutive hyphens
    let mut out = String::new();
    let mut prev_hyphen = false;
    for c in slug.chars() {
        if c == '-' {
            if !prev_hyphen { out.push(c); }
            prev_hyphen = true;
        } else {
            out.push(c);
            prev_hyphen = false;
        }
    }
    out
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateTenantPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let name = payload.name.trim();
    if name.is_empty() {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "Tenant name is required" }))).into_response();
    }

    // Use the frontend-supplied ID (slugified) or derive one from the name
    let raw_id = payload.id.as_deref().unwrap_or(name);
    let id = slugify(raw_id);
    let id = if id.is_empty() { Uuid::new_v4().to_string() } else { id };

    // Reject duplicate IDs — same check ndr-engine does
    if state.db.tenant_id_exists(&id).await {
        return (StatusCode::CONFLICT,
            Json(json!({ "status": "error", "message": format!("Tenant ID '{}' already exists", id) }))).into_response();
    }

    match state.db.create_tenant(&id, name).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ok", "id": id, "message": "Tenant created" }))).into_response(),
        Err(e) => {
            tracing::error!("create_tenant error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to create tenant" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PUT /api/auth/tenants/:id
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct UpdateTenantPayload {
    pub name:   String,
    pub active: Option<bool>,
}

pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<UpdateTenantPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let active = payload.active.unwrap_or(true);
    match state.db.update_tenant(&id, payload.name.trim(), active).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ok", "message": "Tenant updated" }))).into_response(),
        Err(e) => {
            tracing::error!("update_tenant error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update tenant" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/tenants/:id/status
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

    if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    match state.db.set_tenant_active(&id, payload.active).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response(),
        Err(e) => {
            tracing::error!("set_tenant_active error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update tenant status" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/tenants/:id/ai-enabled
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SetAiEnabledPayload {
    pub enabled: bool,
}

pub async fn set_ai_enabled(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<SetAiEnabledPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    match state.db.set_tenant_ai_enabled(&id, payload.enabled).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response(),
        Err(e) => {
            tracing::error!("set_tenant_ai_enabled error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update AI setting" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/auth/tenants/:id/features
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SetFeaturesPayload {
    pub features: Vec<String>,
}

pub async fn set_features(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<SetFeaturesPayload>,
) -> impl IntoResponse {
    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    match state.db.set_tenant_features(&id, &payload.features).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response(),
        Err(e) => {
            tracing::error!("set_tenant_features error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to update features" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tenant Logo: GET / PUT / DELETE /api/auth/tenants/:id/logo
// ─────────────────────────────────────────────────────────────────────────────

const MAX_LOGO_BYTES: usize = 512 * 1024; // 512 KB

#[derive(Deserialize)]
pub struct UploadLogoPayload {
    /// Base64-encoded image or `data:image/...;base64,...` data URL.
    pub data: String,
}

fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub async fn upload_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<UploadLogoPayload>,
) -> impl IntoResponse {
    use base64::Engine as _;
    use redis::AsyncCommands;

    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "tenant_admin" || claims.tenant_id != id {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Only the tenant admin can update this organization's logo" }))).into_response();
    }

    let raw_b64 = payload.data.trim();
    let raw_b64 = match raw_b64.find(";base64,") {
        Some(idx) => &raw_b64[idx + 8..],
        None      => raw_b64,
    };

    if raw_b64.is_empty() || raw_b64.len() > MAX_LOGO_BYTES * 2 {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "Logo image must be non-empty and at most 512 KB" }))).into_response();
    }

    let bytes = match base64::engine::general_purpose::STANDARD.decode(raw_b64) {
        Ok(b)  => b,
        Err(_) => return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "Invalid base64 image payload" }))).into_response(),
    };

    if bytes.is_empty() || bytes.len() > MAX_LOGO_BYTES {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "Logo image must be at most 512 KB" }))).into_response();
    }

    let Some(content_type) = sniff_image_mime(&bytes) else {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "Unsupported image format. Please upload PNG, JPEG, or WebP." }))).into_response();
    };

    let clean_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    match state.db.upsert_tenant_logo(&id, content_type, &clean_b64).await {
        Ok(version) => {
            let mut conn = state.valkey.clone();
            let cache_val = format!("{}|{}|{}", version, content_type, clean_b64);
            let _: redis::RedisResult<()> = conn.set_ex(format!("tenant:logo:{}", id), cache_val, 3600usize).await;
            let _: redis::RedisResult<()> = conn.set_ex(format!("tenant:logo_ver:{}", id), version.to_string(), 300usize).await;
            state.db.log_activity(
                &id,
                &claims.sub,
                "tenant logo updated",
                &format!("/api/auth/tenants/{}/logo", id),
                200,
                "",
                content_type,
            ).await;
            (StatusCode::OK, Json(json!({
                "status": "ok",
                "version": version,
                "content_type": content_type,
            }))).into_response()
        }
        Err(e) => {
            tracing::error!("upsert_tenant_logo error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to save tenant logo" }))).into_response()
        }
    }
}

pub async fn get_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    use axum::http::header;
    use base64::Engine as _;
    use redis::AsyncCommands;

    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.tenant_id != id && claims.role != "super_admin" {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Forbidden" }))).into_response();
    }

    let mut conn = state.valkey.clone();
    let cache_key = format!("tenant:logo:{}", id);
    let cached: Option<String> = conn.get(&cache_key).await.unwrap_or(None);

    let (version, content_type, data_b64) = if let Some(val) = cached {
        let mut parts = val.splitn(3, '|');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(v), Some(ct), Some(b64)) if !ct.is_empty() && !b64.is_empty() => {
                (v.parse::<i64>().unwrap_or(0), ct.to_string(), b64.to_string())
            }
            _ => return (StatusCode::NOT_FOUND, Json(json!({ "status": "error", "message": "No logo set" }))).into_response(),
        }
    } else {
        match state.db.get_tenant_logo(&id).await {
            Ok(Some(logo)) => {
                let cache_val = format!("{}|{}|{}", logo.version, logo.content_type, logo.data_b64);
                let _: redis::RedisResult<()> = conn.set_ex(&cache_key, cache_val, 3600usize).await;
                (logo.version, logo.content_type, logo.data_b64)
            }
            Ok(None) => {
                return (StatusCode::NOT_FOUND, Json(json!({ "status": "error", "message": "No logo set" }))).into_response();
            }
            Err(e) => {
                tracing::error!("get_tenant_logo error: {}", e);
                return (StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "status": "error", "message": "Failed to load logo" }))).into_response();
            }
        }
    };

    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&data_b64) else {
        return (StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "error", "message": "Corrupt logo data" }))).into_response();
    };

    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "private, max-age=3600")
        .header(header::ETAG, format!("\"{}\"", version))
        .body(axum::body::Body::from(bytes))
        .unwrap()
        .into_response()
}

pub async fn delete_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    use redis::AsyncCommands;

    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "tenant_admin" || claims.tenant_id != id {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Only the tenant admin can remove this organization's logo" }))).into_response();
    }

    match state.db.delete_tenant_logo(&id).await {
        Ok(()) => {
            let mut conn = state.valkey.clone();
            let _: redis::RedisResult<()> = conn.del(format!("tenant:logo:{}", id)).await;
            let _: redis::RedisResult<()> = conn.set_ex(format!("tenant:logo_ver:{}", id), "0", 300usize).await;
            state.db.log_activity(
                &id,
                &claims.sub,
                "tenant logo removed",
                &format!("/api/auth/tenants/{}/logo", id),
                200,
                "",
                "",
            ).await;
            (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
        }
        Err(e) => {
            tracing::error!("delete_tenant_logo error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to remove tenant logo" }))).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tenant Color Theme: PUT /api/auth/tenants/:id/theme
// ─────────────────────────────────────────────────────────────────────────────

const ALLOWED_THEMES: &[&str] = &[
    "obsidian-orchid",
    "cyber-ocean",
    "emerald-sentinel",
    "royal-indigo",
    "crimson-ember",
    "arctic-daylight",
];

#[derive(Deserialize)]
pub struct SetThemePayload {
    pub theme: String,
}

pub async fn set_theme(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<SetThemePayload>,
) -> impl IntoResponse {
    use redis::AsyncCommands;

    let claims = match auth(&headers, &state).await {
        Ok(c)  => c,
        Err((s, j)) => return (s, j).into_response(),
    };

    if claims.role != "tenant_admin" || claims.tenant_id != id {
        return (StatusCode::FORBIDDEN,
            Json(json!({ "status": "error", "message": "Only the tenant admin can update this organization's theme" }))).into_response();
    }

    let theme = payload.theme.trim();
    if !ALLOWED_THEMES.contains(&theme) {
        return (StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "Unsupported theme selection" }))).into_response();
    }

    match state.db.set_tenant_theme(&id, theme).await {
        Ok(()) => {
            let mut conn = state.valkey.clone();
            let _: redis::RedisResult<()> = conn.set_ex(format!("tenant:theme:{}", id), theme, 300usize).await;
            state.db.log_activity(
                &id,
                &claims.sub,
                "tenant theme updated",
                &format!("/api/auth/tenants/{}/theme", id),
                200,
                "",
                theme,
            ).await;
            (StatusCode::OK, Json(json!({ "status": "ok", "theme": theme }))).into_response()
        }
        Err(e) => {
            tracing::error!("set_tenant_theme error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": "Failed to save tenant theme" }))).into_response()
        }
    }
}
