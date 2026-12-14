//! Multi-tenancy for the SIEM API on top of the shared NDR auth-service.
//!
//! * **Identity is auth-service's.** Users, tenants, login, logout and
//!   sessions live in auth-service (`ndr.users`, `ndr.tenants`, Valkey).
//!   siem-api only validates its tokens with provigil-common's
//!   `validate_jwt` (same `JWT_SECRET`) and checks that the session is still
//!   alive in Valkey (`ndr:session:<jti>`), so logouts and revocations apply
//!   here too.
//! * **One ClickHouse database per tenant.** auth-service creates
//!   `ndr_<id>` with the NDR tables. siem-api adds the SIEM tables (cloned
//!   from `ndr`) to every tenant database it finds in `ndr.tenants`.
//!   The NDR `default` tenant keeps `ndr`.
//! * **Scoping.** Agents belong to the tenant whose agent key they use
//!   (`X-Tenant-Key`), events carry `metadata["tenant_id"]` and alerts
//!   `data["tenant_id"]`. A user sees only their tenant's data. A
//!   super_admin sees `default` and can pick another tenant with
//!   `?tenant_id=` or the `X-Tenant-Id` header.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use siem_core::{Alert, RawEvent};

use crate::AppState;

/// The NDR main tenant (super admins belong to it).
pub const DEFAULT_TENANT: &str = "default";
pub const DEFAULT_DB: &str = "ndr";

/// SIEM data tables every tenant database gets (cloned from `ndr`).
pub const TENANT_TABLES: &[&str] = &[
    "siem_events",
    "siem_alerts",
    "siem_agents",
    "siem_active_responses",
    "siem_vulnerabilities",
    "siem_agent_commands",
    "ndr_network_flows",
    "ndr_threats",
    "xdr_incidents",
];

/// The authenticated caller (from an auth-service token).
#[derive(Debug, Clone)]
pub struct AuthCtx {
    pub username: String,
    pub role: String,
    pub tenant_id: String,
    pub permissions: Vec<String>,
    pub features: Vec<String>,
    /// Tenant picked with `?tenant_id=` / `X-Tenant-Id` (super_admin only).
    pub requested_tenant: Option<String>,
}

impl AuthCtx {
    pub fn is_super(&self) -> bool {
        self.role == "super_admin" || self.role == "admin"
    }

    pub fn is_tenant_admin(&self) -> bool {
        self.role == "tenant_admin"
    }

    /// The single tenant whose data this request reads and writes.
    pub fn scope(&self) -> String {
        if self.is_super() {
            if let Some(t) = self.requested_tenant.as_deref().filter(|t| !t.is_empty()) {
                return normalize_tenant(t);
            }
        }
        normalize_tenant(&self.tenant_id)
    }

    /// Page permission check, as in the UI (`AuthService.hasPermission`): admin roles have
    /// every page; others need the page, `all`, or the suite of its product (`siem` for SIEM
    /// pages, `edr` for EDR pages). `perm` may name alternatives, "siem-alerts|alerts".
    pub fn has_permission(&self, perm: &str) -> bool {
        self.is_super()
            || self.is_tenant_admin()
            || perm.split('|').any(|perm| {
                let edr = EDR_PERMISSIONS.contains(&perm);
                self.permissions.iter().any(|p| {
                    p == perm
                        || p == "all"
                        // deploying agents is granted on its own, never by a suite
                        || (perm != "siem-agent-deploy" && ((p == "siem" && perm.starts_with("siem") && !edr) || (p == "edr" && edr)))
                })
            })
    }

    /// Whether the caller administers `tenant`.
    pub fn can_manage(&self, tenant: &str) -> bool {
        self.is_super()
            || (self.is_tenant_admin()
                && normalize_tenant(&self.tenant_id) == normalize_tenant(tenant))
    }
}

/// Untagged legacy data and the old SIEM-only `global` id mean `default`.
pub fn normalize_tenant(t: &str) -> String {
    if t.is_empty() || t == "global" {
        DEFAULT_TENANT.to_string()
    } else {
        t.to_string()
    }
}

/// The JWT secret shared with auth-service. There is no default: without
/// it siem-api refuses to start.
pub fn jwt_secret() -> &'static str {
    static SECRET: OnceLock<String> = OnceLock::new();
    SECRET.get_or_init(|| {
        std::env::var("JWT_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                std::fs::read_to_string(crate::data_file_path("jwt_secret.txt"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            })
    })
}

/// Same naming as auth-service (`ndr_<id>`, '-' becomes '_'); `default`
/// keeps `ndr`.
pub fn tenant_db_name(tenant_id: &str) -> String {
    let t = normalize_tenant(tenant_id);
    if t == DEFAULT_TENANT {
        return DEFAULT_DB.to_string();
    }
    let s: String = t
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("ndr_{s}")
}

/// A computer seen through a collector (`fwd-<collector>-<host>`) without an entry of its own is
/// its collector's client's: the agent list forgets entries not stored yet, and their events must
/// not go to the default client.
pub fn tenant_of(map: &HashMap<String, String>, agent_id: &str) -> String {
    map.get(agent_id)
        .or_else(|| map.get(crate::collectors::split(agent_id)?.0))
        .cloned()
        .unwrap_or_else(|| DEFAULT_TENANT.to_string())
}

/// Tenant of an alert: `data["tenant_id"]`, else its agent's tenant.
pub fn alert_tenant(a: &Alert, agent_tenants: &HashMap<String, String>) -> String {
    if let Some(t) = a.data.get("tenant_id").and_then(|v| v.as_str()) {
        return normalize_tenant(t);
    }
    tenant_of(agent_tenants, &a.agent.id)
}

/// Tenant of an event: `metadata["tenant_id"]`, else its agent's tenant.
pub fn event_tenant(e: &RawEvent, agent_tenants: &HashMap<String, String>) -> String {
    if let Some(t) = e.metadata.get("tenant_id") {
        return normalize_tenant(t);
    }
    tenant_of(agent_tenants, &e.agent_id)
}

pub fn tag_alert(mut a: Alert, tenant: &str) -> Alert {
    a.data.insert(
        "tenant_id".into(),
        serde_json::Value::String(normalize_tenant(tenant)),
    );
    a
}

// ───────────────────────── agent keys ─────────────────────────

/// Per-tenant agent keys: agents send their tenant's key as `X-Tenant-Key`.
/// Stored in ClickHouse (`ndr.tenant_agent_keys`); this is the
/// in-memory copy, loaded at startup and written through on every change.
pub struct AgentKeys {
    keys: RwLock<HashMap<String, String>>,
}

impl AgentKeys {
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
        }
    }

    /// Loads the keys stored in ClickHouse.
    pub async fn load_from(&self, db: &crate::db::ClickHouseDb) {
        if let Some(rows) = db.fetch_tenant_agent_keys().await {
            let mut m = self.keys.write().unwrap();
            for r in rows {
                m.insert(normalize_tenant(&r.tenant_id), r.agent_key);
            }
            tracing::info!("Loaded {} tenant agent keys from ClickHouse", m.len());
        }
    }

    fn new_key() -> String {
        format!(
            "tk_{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        )
    }

    /// The tenant's key, created (and stored) on first use. A key is only made when the stored
    /// ones could be read: a key made while the database is unreachable would replace the one the
    /// tenant's install commands and the gateway use.
    pub async fn get_or_create(&self, db: &crate::db::ClickHouseDb, tenant: &str) -> Result<String, String> {
        let t = normalize_tenant(tenant);
        if let Some(k) = self.keys.read().unwrap().get(&t) {
            return Ok(k.clone());
        }
        // not in memory: read the stored keys again (they may not have loaded at start)
        let Some(rows) = db.fetch_tenant_agent_keys().await else {
            return Err("the database is not reachable; try again in a minute".into());
        };
        let created = {
            let mut m = self.keys.write().unwrap();
            for r in rows {
                m.entry(normalize_tenant(&r.tenant_id)).or_insert(r.agent_key);
            }
            if let Some(k) = m.get(&t) {
                return Ok(k.clone());
            }
            let k = Self::new_key();
            m.insert(t.clone(), k.clone());
            k
        };
        db.save_tenant_agent_key(&t, &created).await;
        Ok(created)
    }

    /// Issues a new key for the tenant (the old one stops working).
    pub async fn rotate(&self, db: &crate::db::ClickHouseDb, tenant: &str) -> String {
        let t = normalize_tenant(tenant);
        let k = Self::new_key();
        self.keys.write().unwrap().insert(t.clone(), k.clone());
        db.save_tenant_agent_key(&t, &k).await;
        k
    }

    #[cfg(test)]
    pub fn set_for_test(&self, tenant: &str, key: &str) {
        self.keys.write().unwrap().insert(tenant.to_string(), key.to_string());
    }

    /// The tenant a key belongs to.
    pub fn tenant_for(&self, key: &str) -> Option<String> {
        let m = self.keys.read().unwrap();
        m.iter()
            .find(|(_, k)| constant_time_eq(k.as_bytes(), key.as_bytes()))
            .map(|(t, _)| t.clone())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ───────────────────────── sessions (Valkey) ─────────────────────────

static VALKEY: OnceLock<redis::aio::ConnectionManager> = OnceLock::new();

/// Connects to the Valkey instance auth-service writes its sessions to.
pub async fn init_valkey() -> Result<(), String> {
    let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let client = redis::Client::open(url.as_str()).map_err(|e| format!("VALKEY_URL {url}: {e}"))?;
    let cm = redis::aio::ConnectionManager::new(client)
        .await
        .map_err(|e| format!("Valkey {url}: {e}"))?;
    let _ = VALKEY.set(cm);
    Ok(())
}

/// The session store's connection (None before `init_valkey`).
pub(crate) fn valkey() -> Option<redis::aio::ConnectionManager> {
    VALKEY.get().cloned()
}

/// Whether the session store answers (the platform health page).
pub async fn valkey_ok() -> bool {
    let Some(cm) = VALKEY.get() else { return false };
    let mut c = cm.clone();
    redis::cmd("PING")
        .query_async::<_, String>(&mut c)
        .await
        .is_ok()
}

/// Takes a platform-wide lock in Valkey (`SET key 1 NX EX ttl`), shared by every
/// siem-api; false when another holds it or Valkey does not answer.
pub async fn valkey_lock(key: &str, ttl_secs: u64) -> bool {
    let Some(cm) = VALKEY.get() else { return false };
    let mut c = cm.clone();
    redis::cmd("SET")
        .arg(key)
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(ttl_secs)
        .query_async::<_, Option<String>>(&mut c)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// Adds 1 to a Valkey counter that expires `ttl_secs` after its first use; the new
/// value, or None when Valkey does not answer.
pub async fn valkey_incr(key: &str, ttl_secs: u64) -> Option<u64> {
    let mut c = VALKEY.get()?.clone();
    let n: u64 = redis::cmd("INCR").arg(key).query_async(&mut c).await.ok()?;
    if n == 1 {
        let _ = redis::cmd("EXPIRE")
            .arg(key)
            .arg(ttl_secs)
            .query_async::<_, i64>(&mut c)
            .await;
    }
    Some(n)
}

pub async fn valkey_unlock(key: &str) {
    if let Some(cm) = VALKEY.get() {
        let mut c = cm.clone();
        let _ = redis::cmd("DEL")
            .arg(key)
            .query_async::<_, i64>(&mut c)
            .await;
    }
}

/// Whether auth-service still has this session (logout / force-logout
/// delete it).
async fn session_alive(jti: &str) -> Result<bool, Response> {
    let Some(cm) = VALKEY.get() else {
        return Err(service_unavailable());
    };
    let mut c = cm.clone();
    redis::cmd("EXISTS")
        .arg(format!("ndr:session:{jti}"))
        .query_async::<_, i64>(&mut c)
        .await
        .map(|n| n > 0)
        .map_err(|_| service_unavailable())
}

fn service_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "status": "error", "message": "Session store unavailable" })),
    )
        .into_response()
}

fn unauthorized(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "status": "error", "message": msg })),
    )
        .into_response()
}

pub fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "status": "error", "message": "Forbidden" })),
    )
        .into_response()
}

/// The routes agents call: they carry the agent's or the tenant's key, so never in clear text
/// across the network ([`refuse_plain_agents`]).
fn is_agent_route(method: &Method, path: &str) -> bool {
    let p = path.trim_end_matches('/');
    matches!(p, "/api/v1/ingest" | "/api/events/ingest" | "/api/v1/events/ingest" | "/api/v1/agent/commands/ack" | "/api/v1/agents/enroll" | "/api/v1/agent/state")
        || (method == Method::GET && p == "/api/v1/agent/commands")
        || (method == Method::GET && p.starts_with("/api/agents/") && p.ends_with("/commands"))
        || (method == Method::POST && p.starts_with("/api/v1/agents/") && p.ends_with("/keepalive"))
        || (method == Method::POST && p.starts_with("/api/v1/agents/") && p.ends_with("/response_result"))
        // the ProVigil agent's YARA rules: checked against the agent's own key in the handler
        || (method == Method::GET && p.starts_with("/api/v1/agents/") && p.ends_with("/yara-rules"))
        // the ProVigil agent's group configuration: checked against its own key in the handler
        // (`/live/config` is the console's query of the agent: it needs a user token)
        || (method == Method::GET && p.starts_with("/api/v1/agents/") && p.ends_with("/config") && !p.ends_with("/live/config"))
}

/// The plain port: an agent on another host gets 426 and must use TLS (the HTTPS port or gRPC),
/// unless `SIEM_AGENT_PLAIN=1`. This host stays allowed (local tests, the load tool, the dev
/// proxy). The peer is the socket's: a header cannot fake it.
pub async fn refuse_plain_agents(ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>, req: Request<Body>, next: Next) -> Response {
    if is_agent_route(req.method(), req.uri().path()) && !peer.ip().to_canonical().is_loopback() && std::env::var("SIEM_AGENT_PLAIN").as_deref() != Ok("1") {
        let message = "Agents connect over TLS: use the HTTPS or gRPC address of /api/server-info";
        return (StatusCode::UPGRADE_REQUIRED, Json(serde_json::json!({ "status": "error", "message": message }))).into_response();
    }
    next.run(req).await
}

/// Routes that work without a user token (agents, health, downloads).
fn is_public(method: &Method, path: &str) -> bool {
    let p = path.trim_end_matches('/');
    is_agent_route(method, path)
        || matches!(p, "/api/health" | "/health")
        // the server's own addresses and CA certificate, for the install command
        || (method == Method::GET && p == "/api/server-info")
        || p.starts_with("/downloads/")
        // other deployments: authenticated by their member token in the handler
        || p.starts_with("/api/v1/swarm/hub/")
        || (method == Method::POST && (p == "/api/client-errors" || p == "/api/admin/client-errors"))
        // managed sites' health reports: authenticated by their report token in the handler
        || (method == Method::POST && p == "/api/v1/sites/health-report")
        // ProVigil nodes: signed with their join token or node key, checked in the handler
        || (method == Method::POST && (p == "/api/cluster/join" || p == "/api/cluster/heartbeat" || p == "/api/cluster/cert"))
        || (method == Method::GET && p == "/api/cluster/layout")
        // log intake: authenticated by the source's ingest key in the handler
        || (method == Method::POST && (p == "/api/siem/wec" || p == "/api/siem/ingest"))
        // the TAXII server for partners: the client id and its share token (HTTP Basic) in the handler
        || (method == Method::GET && (p == "/api/taxii2" || p.starts_with("/api/taxii2/")))
        || method == Method::OPTIONS
}

fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then(|| percent_decode(v))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Token from `Authorization: Bearer`, the auth-service `ndr_token` cookie,
/// or (WebSockets only) `?token=`.
pub(crate) fn extract_token(req: &Request<Body>, allow_query: bool) -> Option<String> {
    let h = req.headers();
    if let Some(t) = h
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(t.trim().to_string());
    }
    if let Some(t) = h
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| {
            c.split(';')
                .find_map(|p| p.trim().strip_prefix("ndr_token=").map(str::to_owned))
        })
    {
        return Some(t);
    }
    if allow_query {
        return query_param(req.uri().query(), "token");
    }
    None
}

/// Builds the caller's context from an auth-service token.
pub async fn ctx_from_token(state: &AppState, token: &str) -> Result<AuthCtx, Response> {
    let claims = provigil_common::validate_jwt(token, jwt_secret())
        .map_err(|_| unauthorized("Token invalid or expired"))?;
    if !session_alive(&claims.jti).await? {
        return Err(unauthorized("Session revoked — please log in again"));
    }
    let tenant = normalize_tenant(&claims.tenant_id);
    if tenant != DEFAULT_TENANT {
        let tenants = state.tenants.read().unwrap();
        // Unknown until the first registry sync: let auth-service's word stand.
        if let Some(t) = tenants.iter().find(|t| t.id == tenant) {
            if !t.active {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "status": "error", "code": "TENANT_DISABLED", "message": "Tenant is disabled" })),
                )
                    .into_response());
            }
        }
    }
    let role = if claims.role == "admin" {
        "super_admin".to_string()
    } else {
        claims.role
    };
    Ok(AuthCtx {
        username: claims.sub,
        role,
        tenant_id: tenant,
        permissions: claims.permissions,
        features: claims.features,
        requested_tenant: None,
    })
}

/// Axum middleware: authenticates every non-public route.
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let is_ws = matches!(path.as_str(), "/ws" | "/ws/alerts" | "/api/ws");
    let token = extract_token(&req, is_ws);

    if is_public(req.method(), &path) {
        // Public routes still get the caller's context when a valid token came along.
        if let Some(t) = token {
            if let Ok(ctx) = ctx_from_token(&state, &t).await {
                req.extensions_mut().insert(ctx);
            }
        }
        return next.run(req).await;
    }

    let Some(token) = token else {
        return unauthorized("Unauthorized");
    };
    let mut ctx = match ctx_from_token(&state, &token).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if ctx.is_super() {
        ctx.requested_tenant = req
            .headers()
            .get("x-tenant-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .or_else(|| query_param(req.uri().query(), "tenant_id"));
    }
    // Page permissions (assigned in auth-service): analysts only reach the
    // APIs of the pages they were given. Admin roles see every page.
    if let Some(perm) = required_permission(req.method(), &path) {
        if !ctx.has_permission(perm) {
            crate::activity::record(&state, &ctx, req.method(), &path, 403, req.headers());
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "status": "error", "code": "PERMISSION_DENIED", "message": format!("Missing permission '{perm}'") })),
            )
                .into_response();
        }
    }
    // Licence: the module an API belongs to (super admins, and clients whose list was never
    // set, may use every module; the platform's own APIs belong to none)
    if let Some(module) = required_module(&path) {
        // "ndr|siem": either module
        if !module.split('|').any(|m| provigil_common::modules::allows(&ctx.role, &ctx.features, m)) {
            crate::activity::record(&state, &ctx, req.method(), &path, 403, req.headers());
            return (StatusCode::FORBIDDEN, [(axum::http::header::CONTENT_TYPE, "application/json")], provigil_common::modules::refusal(module)).into_response();
        }
    }
    // Per-agent routes: another tenant's agent does not exist for the caller.
    if let Some(agent_id) = agent_id_in_path(&path) {
        let owner = tenant_of(&state.agent_tenants.read().unwrap(), agent_id);
        if owner != ctx.scope() {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "status": "error", "message": "Agent not found" })),
            )
                .into_response();
        }
    }
    let (method, headers) = (req.method().clone(), req.headers().clone());
    req.extensions_mut().insert(ctx.clone());
    let resp = next.run(req).await;
    crate::activity::record(&state, &ctx, &method, &path, resp.status().as_u16(), &headers);
    resp
}

/// Taking in logs (ingest keys, syslog devices, Microsoft 365, connectors): for the SIEM, or for
/// UEBA's sign-ins. Alternatives are split on `|` by the auth middleware.
pub(crate) const LOG_MODULES: &str = "siem|ueba";
/// The EDR pages' permissions. They keep their `siem-` names from when EDR was part of SIEM, so
/// the pages already given to users stay given; the `edr` suite grants them, `siem` no longer does.
/// SIEM clients have no agent on their PCs: their page is Collectors (`siem-collectors`).
pub(crate) const EDR_PERMISSIONS: [&str; 5] = ["siem-agents", "siem-vulnerabilities", "siem-compliance", "siem-fim", "siem-active-response"];

/// The licence module an API belongs to; None = the platform (settings, admin, health, support,
/// sessions, the platform figures and sensor lists) and SIEM-shaped copies of NDR addresses the
/// one console no longer calls (NDR pages call the NDR engine under /api/ndr).
fn required_module(path: &str) -> Option<&'static str> {
    use provigil_common::modules::{AI, SIEM, SOAR, THREAT_INTEL, UEBA};
    let p = path.trim_end_matches('/');
    let under = |prefix: &str| p == prefix || p.starts_with(&format!("{prefix}/"));
    const SIEM_PREFIXES: [&str; 31] = [
        "/api/v1/agents", "/api/v1/agent", "/api/agents", "/agents", "/api/v1/active-response", "/api/v1/alerts",
        "/api/v1/compliance", "/api/v1/deploy", "/api/v1/edr", "/api/v1/endpoint-policies", "/api/v1/events",
        "/api/v1/fim", "/api/v1/groups", "/api/v1/logtest", "/api/v1/manager", "/api/v1/mitre", "/api/v1/parsers",
        "/api/v1/posture", "/api/v1/rules", "/api/v1/segments", "/api/v1/siem", "/api/v1/simulate", "/api/v1/syscheck",
        "/api/v1/syslog", "/api/v1/vulnerabilities", "/api/v1/redswarm", "/api/v1/risk-fabric", "/api/v1/intent",
        "/api/v1/deception", "/api/siem", "/api/sources",
    ];
    const SIEM_MORE: [&str; 4] = ["/api/v1/stats", "/api/v1/tenant", "/api/rules", "/syscheck"];
    // the case figures come from the SOAR cases (NDR's and SIEM's), not from SIEM data
    if ["/api/soar", "/api/v1/soar", "/api/blocks", "/api/isolate", "/api/unisolate", "/api/isolations", "/api/v1/siem/incidents/metrics"].iter().any(|x| under(x)) {
        return Some(SOAR);
    }
    if ["/api/threat-intel", "/api/v1/threat-intel", "/api/v1/siem/intel", "/api/v1/swarm"].iter().any(|x| under(x)) {
        return Some(THREAT_INTEL);
    }
    if ["/api/v1/ai", "/api/aria"].iter().any(|x| under(x)) {
        return Some(AI);
    }
    if under("/api/v1/ueba") || under("/api/v1/ad") {
        return Some(UEBA);
    }
    if under("/api/v1/reports") {
        return Some("ndr|siem|edr|ueba");
    }
    // Azure flow logs are network flows: NDR reads them too
    if under("/api/siem/connectors/azure-flows") {
        return Some("ndr|siem|ueba");
    }
    // the approval policy for automatic actions is SOAR's too
    if under("/api/v1/siem/decisions") {
        return Some("siem|soar");
    }
    const LOG_INTAKE: [&str; 8] = [
        "/api/v1/siem/history-import", "/api/siem/connectors", "/api/siem/ingest-keys", "/api/siem/sources", "/api/sources", "/api/v1/syslog",
        "/api/siem/retention", "/api/siem/archive",
    ];
    if LOG_INTAKE.iter().any(|x| under(x)) {
        return Some(LOG_MODULES);
    }
    // a SIEM client's collectors are agents too, so the agent list, groups and deployment answer
    // both (who sees what: required_permission, get_agents); the agent's EDR parts (inventory, FIM, configuration checks,
    // rootcheck, vulnerabilities, live response, tamper protection) to EDR
    const AGENT_PREFIXES: [&str; 6] = ["/api/v1/agents", "/api/agents", "/agents", "/api/v1/deploy", "/api/v1/groups", "/api/v1/segments"];
    const EDR_AGENT_PARTS: [&str; 9] = ["fim", "inventory", "live-response", "live", "rootcheck", "sca", "syscollector", "tamper", "vulnerabilities"];
    if AGENT_PREFIXES.iter().any(|x| under(x)) {
        let edr_part = p.split('/').skip(4).any(|s| EDR_AGENT_PARTS.contains(&s));
        return Some(if edr_part { provigil_common::modules::EDR } else { "siem|edr" });
    }
    // XDR incidents correlate host alerts (SIEM or EDR) with network detections
    if under("/api/v1/xdr") || under("/api/xdr") {
        return Some("siem|edr");
    }
    // the rest of EDR: responses, configuration checks, FIM, vulnerabilities, endpoint policies,
    // asset coverage (owner, 2026-12-14: EDR only)
    const EDR_PREFIXES: [&str; 12] = [
        "/api/v1/assets",
        "/api/v1/agent", "/api/v1/active-response", "/api/v1/compliance", "/api/v1/edr", "/api/v1/endpoint-policies", "/api/v1/fim",
        "/api/v1/syscheck", "/syscheck", "/api/v1/vulnerabilities", "/api/v1/risk-fabric", "/api/v1/intent",
    ];
    // deception decoys sit on the agents too
    if EDR_PREFIXES.iter().any(|x| under(x)) || under("/api/v1/deception") {
        return Some(provigil_common::modules::EDR);
    }
    if SIEM_PREFIXES.iter().chain(SIEM_MORE.iter()).any(|x| under(x)) {
        return Some(SIEM);
    }
    None
}

/// The page permission an API belongs to (the same keys the user editor
/// assigns: `siem-agents`, `siem-fim`, ...). `None`: any signed-in user.
fn required_permission(method: &Method, path: &str) -> Option<&'static str> {
    let p = path.trim_end_matches('/');
    let starts = |prefix: &str| p == prefix || p.starts_with(&format!("{prefix}/"));
    let agent_sub = |sub: &str| {
        (p.starts_with("/api/v1/agents/") || p.starts_with("/api/agents/"))
            && p.contains(&format!("/{sub}"))
    };
    // Executive & Access: management figures and the audit trail (who did what)
    if starts("/api/v1/executive") || starts("/api/v1/audit") {
        Some("executive")
    // pages an NDR client uses too take the NDR permission as well
    } else if starts("/api/v1/swarm/matches") || starts("/api/v1/siem/intel") || starts("/api/threat-intel") || starts("/api/v1/threat-intel") {
        Some("siem-alerts|intel")
    } else if starts("/api/v1/ueba") || starts("/api/v1/ad") {
        Some("ueba")
    } else if starts("/api/v1/assets") {
        Some("siem-agents")
    } else if ["/api/v1/vulnerabilities/import", "/api/v1/vulnerabilities/imported", "/api/v1/vulnerabilities/passive"].iter().any(|x| starts(x)) {
        // the Asset Coverage page shows and imports them
        Some("siem-vulnerabilities|siem-agents")
    } else if starts("/api/v1/vulnerabilities")
        || agent_sub("vulnerabilities")
        || agent_sub("syscollector/packages")
    {
        Some("siem-vulnerabilities")
    } else if starts("/api/v1/compliance") || agent_sub("sca") {
        Some("siem-compliance")
    } else if starts("/api/v1/mitre") {
        Some("siem-mitre")
    } else if starts("/api/v1/fim")
        || agent_sub("fim")
        || p == "/syscheck"
        || p == "/api/v1/syscheck"
    {
        Some("siem-fim")
    } else if starts("/api/v1/active-response") {
        Some("siem-active-response")
    } else if starts("/api/v1/logtest") {
        Some("siem-logtest")
    } else if starts("/api/v1/parsers") {
        Some("siem-parsers")
    } else if starts("/api/siem/sources") || starts("/api/sources") {
        Some("siem-sources")
    } else if starts("/api/soar")
        || starts("/api/v1/soar")
        || starts("/api/blocks")
        || starts("/api/isolate")
        || starts("/api/isolations")
        || starts("/api/unisolate")
    {
        Some("soar")
    } else if starts("/api/v1/siem/sigma")
        || ((starts("/api/rules") || starts("/api/v1/rules")) && method != Method::GET)
    {
        // creating, changing and deleting rules
        Some("siem-rules")
    } else if starts("/api/v1/siem/triage")
        || starts("/api/v1/siem/ai-activity")
        || starts("/api/v1/siem/suppressions")
        || starts("/api/v1/siem/memory")
        || starts("/api/v1/siem/decisions")
        || starts("/api/v1/siem/investigate")
        || starts("/api/v1/siem/copilot")
    {
        Some("siem-alerts")
    } else if agent_sub("process-tree") {
        // investigating an alert
        Some("siem-alerts")
    } else if starts("/api/v1/siem/predictions") || starts("/api/v1/redswarm") {
        Some("siem-mitre")
    } else if starts("/api/v1/siem/retrospective") {
        Some("siem-rules")
    } else if starts("/api/v1/xdr") || starts("/api/xdr") {
        // XDR incidents: network and host alerts, open to NDR and SIEM analysts
        Some("alerts|siem-alerts")
    } else if starts("/api/threat-map") {
        Some("alerts")
    } else if starts("/api/v1/siem/collectors") || starts("/api/v1/siem/collector-images") {
        Some("siem-collectors")
    } else if method == Method::GET && (p == "/api/v1/agents" || p == "/api/agents") {
        // without `siem-agents` the list holds the collectors and their computers only (get_agents)
        Some("siem-agents|siem-collectors")
    } else if starts("/api/v1/agents")
        || starts("/api/v1/risk-fabric")
        || starts("/api/v1/intent")
        || starts("/api/v1/deception")
        || starts("/api/agents")
        || p == "/agents"
        || (method == Method::POST && p == "/api/v1/agent/commands")
    {
        Some("siem-agents")
    } else {
        None
    }
}

/// The `<id>` of `/api/v1/agents/<id>[/...]` and `/api/agents/<id>[/...]`.
fn agent_id_in_path(path: &str) -> Option<&str> {
    let rest = path
        .strip_prefix("/api/v1/agents/")
        .or_else(|| path.strip_prefix("/api/agents/"))?;
    let id = rest.split('/').next().filter(|s| !s.is_empty())?;
    (id != "enroll" && id != "deactivated" && id != "telemetry").then_some(id)
}

// ───────────────────────── tenant registry sync ─────────────────────────

#[derive(Debug, clickhouse::Row, serde::Deserialize)]
struct NdrTenantRow {
    id: String,
    name: String,
    active: u8,
    ai_enabled: u8,
    features: String,
}

/// Loads `ndr.tenants` into `state.tenants` and makes sure every tenant
/// database has the SIEM tables. Runs at startup and every 30 s, so tenants
/// created in auth-service become usable here within that time.
pub async fn sync_tenants(state: &AppState) {
    if !state.db.is_connected() {
        return;
    }
    let query = "SELECT id, name, active, ai_enabled, coalesce(features, '') AS features FROM ndr.tenants FINAL";
    let rows = match state
        .db
        .root()
        .query(query)
        .fetch_all::<NdrTenantRow>()
        .await
    {
        Ok(r) => r,
        Err(_) => {
            // Self-healing: ensure ai_enabled and updated_at exist in ndr.tenants
            let _ = state
                .db
                .root()
                .query(&provigil_common::ddl::on_cluster(
                    "ALTER TABLE ndr.tenants ADD COLUMN IF NOT EXISTS ai_enabled UInt8 DEFAULT 1",
                ))
                .execute()
                .await;
            let _ = state.db.root().query(&provigil_common::ddl::on_cluster("ALTER TABLE ndr.tenants ADD COLUMN IF NOT EXISTS updated_at DateTime DEFAULT now()")).execute().await;
            match state
                .db
                .root()
                .query(&provigil_common::ddl::on_cluster(query))
                .fetch_all::<NdrTenantRow>()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        "Tenant registry sync: cannot read tenants from ClickHouse: {}",
                        e
                    );
                    return;
                }
            }
        }
    };
    // tables are set up once per tenant per start, not every 30 s (each run is ~100 statements, and
    // a schema change in it was a mutation of the tenant's tables twice a minute); a tenant that is
    // removed or deactivated is set up again when it returns
    static PROVISIONED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    PROVISIONED.lock().unwrap().retain(|id| rows.iter().any(|r| &r.id == id && r.active == 1));
    let mut list = Vec::with_capacity(rows.len());
    for r in rows {
        let db = tenant_db_name(&r.id);
        if r.active == 1 && !PROVISIONED.lock().unwrap().contains(&r.id) {
            match state.db.provision_tenant_db(&r.id).await {
                Ok(_) => PROVISIONED.lock().unwrap().push(r.id.clone()),
                Err(e) => tracing::warn!("Tenant '{}': SIEM tables in {} not ready: {}", r.id, db, e),
            }
        }
        list.push(crate::TenantRecord {
            id: r.id,
            name: r.name,
            plan: "enterprise".into(),
            features: r
                .features
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            created_at: chrono::Utc::now(),
            active: r.active == 1,
            agent_count: 0,
            ai_enabled: r.ai_enabled == 1,
            db_name: db,
        });
    }
    {
        let agent_tenants = state.agent_tenants.read().unwrap();
        for t in list.iter_mut() {
            t.agent_count = agent_tenants.values().filter(|v| **v == t.id).count();
        }
    }
    *state.tenants.write().unwrap() = list;
}

pub fn spawn_tenant_sync(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            sync_tenants(&state).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_collected_computer_without_an_entry_is_its_collectors_clients() {
        let map = HashMap::from([("042".to_string(), "acme".to_string()), ("fwd-042-pc-9".to_string(), "globex".to_string())]);
        assert_eq!(tenant_of(&map, "fwd-042-pc-1.corp.local"), "acme");
        assert_eq!(tenant_of(&map, "fwd-042-pc-9"), "globex");
        assert_eq!(tenant_of(&map, "fwd-077-pc-1"), DEFAULT_TENANT);
        assert_eq!(tenant_of(&map, "999"), DEFAULT_TENANT);
    }

    #[test]
    fn apis_belong_to_their_licence_module() {
        assert_eq!(required_module("/api/v1/agents/001/fim"), Some("edr"), "the agent is EDR");
        assert_eq!(required_module("/api/v1/siem/alerts"), Some("siem"));
        assert_eq!(required_module("/api/siem/dashboard"), Some("siem"));
        assert_eq!(required_module("/api/soar/cases/x/comments"), Some("soar"));
        assert_eq!(required_module("/api/isolate"), Some("soar"));
        assert_eq!(required_module("/api/v1/siem/incidents/metrics"), Some("soar"), "NDR-only tenants see their case figures");
        assert_eq!(required_module("/api/v1/siem/incidents/settings"), Some("siem"), "case rules are SIEM rules");
        assert_eq!(required_module("/api/threat-intel/watchlist"), Some("threat_intel"));
        assert_eq!(required_module("/api/v1/swarm/status"), Some("threat_intel"));
        assert_eq!(required_module("/api/v1/ai/chat"), Some("ai"));
        assert_eq!(required_module("/api/v1/siem/intel/taxii"), Some("threat_intel"), "the feeds are Threat Intelligence");
        for p in ["/api/v1/soar/identity", "/api/v1/soar/email-quarantine/x/restore"] {
            assert_eq!(required_module(p), Some("soar"), "{p}");
            assert_eq!(required_permission(&Method::POST, p), Some("soar"), "{p}");
        }
        for p in ["/api/v1/assets/coverage", "/api/v1/vulnerabilities/import", "/api/v1/vulnerabilities/passive"] {
            assert_eq!(required_module(p), Some("edr"), "{p}: asset coverage is EDR");
        }
        for p in ["/api/xdr/alerts", "/api/xdr/engine/settings"] {
            assert_eq!(required_module(p), Some("siem|edr"), "{p}");
            assert_eq!(required_permission(&Method::GET, p), Some("alerts|siem-alerts"), "{p}");
        }
        for p in ["/api/v1/ueba/all-users", "/api/v1/ad/objects"] {
            assert_eq!(required_module(p), Some("ueba"), "{p}");
            assert_eq!(required_permission(&Method::GET, p), Some("ueba"), "{p}");
        }
        // UEBA without SIEM still takes in sign-in logs
        for p in ["/api/siem/connectors/microsoft", "/api/siem/ingest-keys", "/api/v1/syslog/devices", "/api/siem/retention", "/api/siem/archive/restores"] {
            assert_eq!(required_module(p), Some(LOG_MODULES), "{p}");
        }
        assert_eq!(required_module("/api/v1/siem/decisions/policy"), Some("siem|soar"), "SOAR's approval policy");
        assert_eq!(required_permission(&Method::GET, "/api/v1/swarm/matches"), Some("siem-alerts|intel"));
        assert_eq!(required_module("/api/siem/connectors/azure-flows"), Some("ndr|siem|ueba"), "network flows");
        assert_eq!(required_module("/api/v1/vulnerabilities/summary"), Some("edr"), "agent vulnerabilities are EDR");
        assert_eq!(required_module("/api/v1/xdr/incidents"), Some("siem|edr"));
        assert_eq!(required_module("/api/v1/agents"), Some("siem|edr"), "SIEM pages read the agent list");
        assert_eq!(required_module("/api/v1/agents/001/upgrade"), Some("siem|edr"), "the fleet is SIEM and EDR");
        assert_eq!(required_module("/api/agents/001/sca"), Some("edr"));
        assert_eq!(required_module("/api/v1/deploy/tokens"), Some("siem|edr"));
        assert_eq!(required_module("/api/v1/executive/compare"), None);
        assert_eq!(required_permission(&Method::GET, "/api/v1/siem/intel/taxii"), Some("siem-alerts|intel"));
        // the platform belongs to no module: every client may use it
        for p in ["/api/settings/ai/providers", "/api/admin/usage", "/api/health", "/api/license", "/api/stats", "/api/stats/unified", "/api/sensor-keys", "/api/support/messages", "/api/tenant/features", "/ws", "/api/v1/sites/health-report"] {
            assert_eq!(required_module(p), None, "{p}");
        }
        // a prefix is a path segment, not a string start
        assert_eq!(required_module("/api/soarx"), None);
        assert_eq!(required_module("/api/v1/agentsx"), None);
    }

    #[test]
    fn live_agent_queries_need_a_user_token_and_the_agents_own_config_does_not() {
        assert!(is_public(&Method::GET, "/api/v1/agents/001/config"));
        for p in ["/api/v1/agents/001/live/config", "/api/v1/agents/001/live/config/", "/api/v1/agents/001/live/state"] {
            assert!(!is_public(&Method::GET, p), "{p}");
        }
    }

    #[test]
    fn db_names() {
        assert_eq!(tenant_db_name("default"), "ndr");
        assert_eq!(tenant_db_name("global"), "ndr");
        assert_eq!(tenant_db_name("akm"), "ndr_akm");
        assert_eq!(tenant_db_name("acme-corp"), "ndr_acme_corp");
    }

    #[test]
    fn public_routes() {
        assert!(is_public(&Method::POST, "/api/v1/ingest"));
        assert!(is_public(&Method::GET, "/api/v1/agent/commands"));
        assert!(is_public(&Method::GET, "/api/server-info"));
        assert!(!is_public(&Method::POST, "/api/v1/agent/commands"));
        assert!(!is_public(&Method::GET, "/api/v1/alerts"));
        assert!(!is_public(&Method::POST, "/api/auth/tenants"));
        assert_eq!(
            query_param(Some("a=1&token=x%2Fy"), "token").as_deref(),
            Some("x/y")
        );
    }

    #[test]
    fn agent_routes() {
        for (m, p) in [
            (Method::POST, "/api/v1/agents/enroll"),
            (Method::POST, "/api/v1/agents/7/keepalive"),
            (Method::POST, "/api/v1/ingest"),
            (Method::POST, "/api/events/ingest"),
            (Method::POST, "/api/v1/events/ingest"),
            (Method::POST, "/api/v1/agents/7/response_result"),
            (Method::GET, "/api/v1/agents/7/config"),
            (Method::GET, "/api/v1/agents/7/yara-rules"),
            (Method::GET, "/api/v1/agent/commands"),
            (Method::POST, "/api/v1/agent/commands/ack"),
            (Method::GET, "/api/agents/7/commands"),
            (Method::GET, "/api/v1/agent/state"),
        ] {
            assert!(is_agent_route(&m, p) && is_public(&m, p), "{m} {p}");
        }
        // the console's: its command queue and its queries of an agent, the pages, the downloads
        for (m, p) in [
            (Method::POST, "/api/v1/agent/commands"),
            (Method::GET, "/api/v1/agents/7/live/config"),
            (Method::GET, "/api/v1/agents"),
            (Method::GET, "/api/server-info"),
            (Method::GET, "/downloads/windows/provigil-agent.exe"),
        ] {
            assert!(!is_agent_route(&m, p), "{m} {p}");
        }
    }

    /// The plain port's stack: the same router behind the guard, the peer address given.
    #[tokio::test]
    async fn plain_port_refuses_remote_agents() {
        use axum::extract::connect_info::MockConnectInfo;
        use axum::routing::{get, post};
        async fn serve(peer: &str) -> String {
            let app = axum::Router::new()
                .route("/api/v1/agents/enroll", post(|| async { "enrolled" }))
                .route("/api/v1/stats", get(|| async { "console" }))
                .layer(axum::middleware::from_fn(refuse_plain_agents))
                .layer(MockConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(l, app).await });
            url
        }
        let c = reqwest::Client::new();
        let remote = serve("192.168.1.50:5000").await;
        let r = c.post(format!("{remote}/api/v1/agents/enroll")).send().await.unwrap();
        assert_eq!(r.status(), 426);
        assert_eq!(c.get(format!("{remote}/api/v1/stats")).send().await.unwrap().status(), 200, "the console stays on this port");
        for local in ["127.0.0.1:5000", "[::ffff:127.0.0.1]:5000", "[::1]:5000"] {
            let url = serve(local).await;
            assert_eq!(c.post(format!("{url}/api/v1/agents/enroll")).send().await.unwrap().status(), 200, "{local}");
        }
    }

    #[test]
    fn scope() {
        let mut c = AuthCtx {
            username: "u".into(),
            role: "analyst".into(),
            tenant_id: "akm".into(),
            permissions: vec![],
            features: vec![],
            requested_tenant: Some("other".into()),
        };
        assert_eq!(c.scope(), "akm");
        c.role = "super_admin".into();
        assert_eq!(c.scope(), "other");
        c.requested_tenant = None;
        c.tenant_id = "default".into();
        assert_eq!(c.scope(), "default");
    }

    #[test]
    fn page_permissions() {
        let mut c = AuthCtx {
            username: "u".into(),
            role: "analyst".into(),
            tenant_id: "acm".into(),
            permissions: vec![],
            features: vec![],
            requested_tenant: None,
        };
        assert!(!c.has_permission("siem-agents"));
        c.permissions = vec!["siem-agents".into()];
        assert!(c.has_permission("siem-agents") && !c.has_permission("siem-fim"));
        c.permissions = vec!["intel".into()];
        assert!(c.has_permission("siem-alerts|intel") && !c.has_permission("siem-alerts|alerts"), "either alternative");
        c.permissions = vec!["siem".into()];
        assert!(c.has_permission("siem-alerts") && !c.has_permission("dashboard"));
        assert!(!c.has_permission("ueba"), "UEBA is its own module, not in the SIEM suite");
        assert!(!c.has_permission("siem-fim"), "EDR pages are not in the SIEM suite");
        c.permissions = vec!["edr".into()];
        assert!(c.has_permission("siem-fim") && c.has_permission("siem-agents") && !c.has_permission("siem-alerts"), "the EDR suite");
        assert!(!c.has_permission("siem-collectors"), "SIEM pages are not in the EDR suite");
        for (method, path, perm) in [
            (Method::GET, "/api/v1/siem/collectors", "siem-collectors"),
            (Method::GET, "/api/v1/siem/collector-images", "siem-collectors"),
            (Method::GET, "/api/v1/agents", "siem-agents|siem-collectors"),
            (Method::DELETE, "/api/v1/agents/042", "siem-agents"),
            (Method::GET, "/api/v1/agents/042/inventory", "siem-agents"),
            (Method::GET, "/api/v1/risk-fabric/summary", "siem-agents"),
            (Method::GET, "/api/v1/intent/summary", "siem-agents"),
            (Method::GET, "/api/v1/deception/assets", "siem-agents"),
            (Method::POST, "/api/isolate", "soar"),
            (Method::GET, "/api/isolations", "soar"),
            (Method::POST, "/api/unisolate", "soar"),
        ] {
            assert_eq!(required_permission(&method, path), Some(perm), "{path}");
        }
        c.permissions = vec!["siem".into()];
        assert!(c.has_permission("siem-collectors") && !c.has_permission("siem-agents"), "SIEM has collectors, EDR the endpoints");
        c.permissions = vec!["edr".into()];
        assert!(
            !c.has_permission("siem-agent-deploy"),
            "deploying agents is granted on its own"
        );
        c.permissions = vec!["edr".into(), "siem-agent-deploy".into()];
        assert!(c.has_permission("siem-agent-deploy"));
        assert!(!c.has_permission("executive"), "Executive & Access is granted on its own");
        assert_eq!(required_permission(&Method::GET, "/api/v1/audit/activity"), Some("executive"));
        c.permissions = vec!["all".into()];
        assert!(c.has_permission("dashboard"));
    }
}
