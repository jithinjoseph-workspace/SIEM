//! Microsoft 365 / Entra ID / Defender connector: pulls a client's Microsoft Graph logs.
//!
//! A tenant admin enters an Entra ID app registration (directory id, client id, client
//! secret; the app needs AuditLog.Read.All and SecurityAlert.Read.All, application permissions).
//! Every 5 minutes siem-api takes a token (client credentials) and reads, from each source's
//! cursor on:
//! - sign-ins (`/auditLogs/signIns`, Entra ID P1/P2) and directory audits
//!   (`/auditLogs/directoryAudits`): manager-style events, archived and checked like the
//!   agents' events (Sigma's `product: azure` rules, `service: signinlogs` / `auditlogs`);
//! - Defender alerts (`/security/alerts_v2`): alerts as they are, Microsoft already judged them.
//!
//! The client shows one computer-like entry, "Microsoft 365" (like an ingest source).
//! Design reasons: specs/microsoft-connector.md.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use crate::tenancy::AuthCtx;
use crate::AppState;

const DDL: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS ms_connectors (tenant_id String, azure_tenant String, client_id String, secret String, enabled UInt8, updated_by String DEFAULT '', updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY tenant_id",
    "CREATE TABLE IF NOT EXISTS ms_connector_state (tenant_id String, source String, cursor String, last_run UInt64, last_ok UInt64, last_error String, fetched UInt64, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (tenant_id, source)",
];

const POLL: Duration = Duration::from_secs(300);
/// Sign-ins and audits reach Graph minutes late: each read starts this far before the cursor,
/// and the ids already sent are skipped.
const LAG_MINUTES: i64 = 15;
/// A first read (or one after a long stop) goes back at most a day.
const FIRST_HOURS: i64 = 24;
const PAGE: u32 = 999;
/// Pages per source per run; the rest comes next run (the cursor stops at the last record sent).
const MAX_PAGES: usize = 50;

/// (path, time field, location) of each source.
const SOURCES: [(&str, &str, &str); 3] = [
    ("auditLogs/signIns", "createdDateTime", "signinlogs"),
    ("auditLogs/directoryAudits", "activityDateTime", "auditlogs"),
    ("security/alerts_v2", "createdDateTime", "alerts"),
];

fn graph_url() -> String {
    std::env::var("MS_GRAPH_URL").unwrap_or_else(|_| "https://graph.microsoft.com/v1.0".into())
}

fn login_url() -> String {
    std::env::var("MS_LOGIN_URL").unwrap_or_else(|_| "https://login.microsoftonline.com".into())
}

fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(60)).build().expect("http client"))
}

pub(crate) fn now_secs() -> u64 {
    Utc::now().timestamp() as u64
}

// ───────────────────────────── configuration ─────────────────────────────

#[derive(Clone, Debug, clickhouse::Row, serde::Serialize, Deserialize)]
pub(crate) struct Config {
    pub(crate) tenant_id: String,
    pub(crate) azure_tenant: String,
    pub(crate) client_id: String,
    pub(crate) secret: String,
    enabled: u8,
    updated_by: String,
    updated_at: u64,
}

#[derive(Clone, Debug, clickhouse::Row, serde::Serialize, Deserialize)]
pub(crate) struct SourceState {
    pub(crate) tenant_id: String,
    pub(crate) source: String,
    pub(crate) cursor: String,
    pub(crate) last_run: u64,
    pub(crate) last_ok: u64,
    pub(crate) last_error: String,
    pub(crate) fetched: u64,
    pub(crate) updated_at: u64,
}

pub(crate) async fn insert<T: clickhouse::Row + serde::Serialize>(state: &AppState, table: &str, row: &T) -> Result<(), String> {
    let mut ins = state.db.main().insert(table).map_err(|e| e.to_string())?;
    ins.write(row).await.map_err(|e| e.to_string())?;
    ins.end().await.map_err(|e| e.to_string())
}

async fn config(state: &AppState, tenant: &str) -> Option<Config> {
    state.db.main().query("SELECT ?fields FROM ms_connectors FINAL WHERE tenant_id = ?").bind(tenant).fetch_optional().await.ok().flatten()
}

async fn states(state: &AppState, tenant: &str) -> Vec<SourceState> {
    state.db.main().query("SELECT ?fields FROM ms_connector_state FINAL WHERE tenant_id = ?").bind(tenant).fetch_all().await.unwrap_or_default()
}

/// A directory id (GUID) or a domain: it goes into the token URL's path.
fn valid_azure_tenant(t: &str) -> bool {
    !t.is_empty() && t.len() <= 100 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') && !t.starts_with('.')
}

fn valid_guid(t: &str) -> bool {
    uuid::Uuid::parse_str(t).is_ok()
}

/// Creates the tables (at start).
pub async fn load(state: &AppState) {
    for ddl in DDL {
        if let Err(e) = state.db.main().query(&provigil_common::ddl::on_cluster(ddl)).execute().await {
            tracing::warn!("microsoft connector table: {e}");
        }
    }
}

// ───────────────────────────── Graph ─────────────────────────────

async fn token(azure_tenant: &str, client_id: &str, secret: &str) -> Result<String, String> {
    token_for(azure_tenant, client_id, secret, "https://graph.microsoft.com/.default").await
}

/// A client-credentials token for another Microsoft API (`scope` = "<resource>/.default").
pub(crate) async fn token_for(azure_tenant: &str, client_id: &str, secret: &str, scope: &str) -> Result<String, String> {
    let url = format!("{}/{}/oauth2/v2.0/token", login_url(), azure_tenant);
    let r = http()
        .post(&url)
        .form(&[("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", secret), ("scope", scope)])
        .send()
        .await
        .map_err(|e| format!("token request: {e}"))?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or_default();
    match v["access_token"].as_str() {
        Some(t) if status.is_success() => Ok(t.to_string()),
        _ => Err(format!("sign-in refused ({status}): {}", v["error_description"].as_str().or(v["error"].as_str()).unwrap_or("no reason given").lines().next().unwrap_or(""))),
    }
}

/// A Graph token from the client's Entra ID app (the connector's settings), for SOAR's identity
/// and mail actions (soar_identity.rs). Those need User.ReadWrite.All,
/// User.RevokeSessions.All and Mail.ReadWrite (application permissions) on the same app.
pub(crate) async fn graph_token(state: &AppState, tenant: &str) -> Result<String, String> {
    let cfg = config(state, tenant).await.ok_or("No Microsoft 365 connector is set up for this client (Log Sources page)")?;
    token(&cfg.azure_tenant, &cfg.client_id, &crate::secrets::open(&cfg.secret)).await
}

pub(crate) fn graph_base() -> String {
    graph_url()
}

pub(crate) fn graph_http() -> &'static reqwest::Client {
    http()
}

async fn get(url: &str, bearer: &str) -> Result<Value, String> {
    let r = http().get(url).bearer_auth(bearer).send().await.map_err(|e| e.to_string())?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or_default();
    if status.is_success() {
        return Ok(v);
    }
    let msg = v["error"]["message"].as_str().unwrap_or("").to_string();
    Err(match status.as_u16() {
        403 => format!("permission missing (403): {msg}"),
        429 => "throttled by Microsoft (429): read again next run".into(),
        _ => format!("{status}: {msg}"),
    })
}

/// Graph's time literal: whole seconds, UTC.
fn graph_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn first_url(path: &str, field: &str, from: DateTime<Utc>) -> String {
    format!("{}/{path}?$filter={field}%20ge%20{}&$orderby={field}%20asc&$top={PAGE}", graph_url(), graph_time(from))
}

pub(crate) fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

// ───────────────────────────── events ─────────────────────────────

/// The client's one entry: `ms365-<hash of the client>`.
fn agent_id(tenant: &str) -> String {
    let h: String = Sha256::digest(tenant.as_bytes()).iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("ms365-{h}")
}

pub(crate) fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        o => o.to_string(),
    }
}

/// The manager's time format (what the agents send).
fn manager_time(t: &str) -> String {
    parse_time(t).unwrap_or_else(Utc::now).format("%Y-%m-%dT%H:%M:%S%.3f%z").to_string()
}

fn sign_in_line(r: &Value) -> String {
    let code = r["status"]["errorCode"].as_i64().unwrap_or(0);
    let outcome = if code == 0 { "success".to_string() } else { format!("failure {code}: {}", s(&r["status"]["failureReason"])) };
    format!(
        "Microsoft sign-in: {} to {} from {} ({}) via {}: {outcome}",
        s(&r["userPrincipalName"]),
        s(&r["appDisplayName"]),
        s(&r["ipAddress"]),
        s(&r["location"]["countryOrRegion"]),
        s(&r["clientAppUsed"])
    )
}

fn audit_line(r: &Value) -> String {
    let by = r["initiatedBy"]["user"]["userPrincipalName"].as_str().or(r["initiatedBy"]["app"]["displayName"].as_str()).unwrap_or("");
    let targets: Vec<String> = r["targetResources"].as_array().map(|a| a.iter().map(|t| t["userPrincipalName"].as_str().or(t["displayName"].as_str()).unwrap_or("").to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    format!("Microsoft audit: {} by {by} on {} ({}): {}", s(&r["activityDisplayName"]), targets.join(", "), s(&r["category"]), s(&r["result"]))
}

/// A sign-in or audit record as a manager-style event (`data.microsoft` is the record).
fn event(r: &Value, location: &str, time_field: &str, agent: &str) -> Value {
    let (full_log, srcip, user) = if location == "signinlogs" {
        (sign_in_line(r), s(&r["ipAddress"]), s(&r["userPrincipalName"]))
    } else {
        (audit_line(r), s(&r["initiatedBy"]["user"]["ipAddress"]), s(&r["initiatedBy"]["user"]["userPrincipalName"]))
    };
    let mut data = Map::new();
    let mut m = r.as_object().cloned().unwrap_or_default();
    m.insert("source".into(), json!(location));
    data.insert("microsoft".into(), Value::Object(m));
    if !srcip.is_empty() {
        data.insert("srcip".into(), json!(srcip));
    }
    if !user.is_empty() {
        data.insert("dstuser".into(), json!(user));
    }
    json!({
        "timestamp": manager_time(r[time_field].as_str().unwrap_or("")),
        "agent": { "id": agent, "name": "Microsoft 365" },
        "manager": { "name": "provigil" },
        "location": format!("microsoft:{location}"),
        "decoder": { "name": "microsoft_graph" },
        "full_log": full_log,
        "data": Value::Object(data),
    })
}

/// The ProVigil level of a Defender severity.
fn defender_level(sev: &str) -> u8 {
    match sev {
        "high" => 12,
        "medium" => 8,
        "low" => 5,
        _ => 3,
    }
}

/// 940000-949999 from the Defender alert's title, so triage and suppressions group per kind.
fn defender_rule(title: &str) -> u32 {
    let h = title.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    940_000 + (h % 10_000) as u32
}

/// A Defender alert (`alerts_v2`) as a ProVigil alert.
fn defender_alert(r: &Value, agent: &str) -> siem_core::Alert {
    let title = s(&r["title"]);
    let technique = r["mitreTechniques"].as_array().and_then(|a| a.first()).and_then(Value::as_str).map(String::from);
    let device = r["evidence"].as_array().and_then(|e| e.iter().find_map(|x| x["deviceDnsName"].as_str())).unwrap_or("").to_string();
    let user = r["evidence"].as_array().and_then(|e| e.iter().find_map(|x| x["userAccount"]["userPrincipalName"].as_str().or(x["userAccount"]["accountName"].as_str()))).map(String::from);
    let ip = r["evidence"].as_array().and_then(|e| e.iter().find_map(|x| x["ipAddress"].as_str())).map(String::from);
    let mut data = HashMap::new();
    data.insert("microsoft".into(), json!({ "source": "alerts", "id": r["id"], "serviceSource": r["serviceSource"], "detectionSource": r["detectionSource"],
        "category": r["category"], "severity": r["severity"], "status": r["status"], "alertWebUrl": r["alertWebUrl"], "incidentId": r["incidentId"],
        "description": r["description"], "recommendedActions": r["recommendedActions"], "device": device, "evidence": r["evidence"] }));
    siem_core::Alert {
        id: uuid::Uuid::new_v4(),
        timestamp: parse_time(r["createdDateTime"].as_str().unwrap_or("")).unwrap_or_else(Utc::now),
        rule: siem_core::RuleAlertInfo {
            id: defender_rule(&title),
            level: defender_level(r["severity"].as_str().unwrap_or("")),
            description: format!("Microsoft Defender: {title}"),
            groups: vec!["microsoft".into(), "defender".into(), s(&r["serviceSource"]), s(&r["category"])].into_iter().filter(|g| !g.is_empty()).collect(),
            mitre: technique.map(|t| siem_core::MitreAttack { id: t, tactic: s(&r["category"]), technique: String::new() }),
        },
        agent: siem_core::AgentAlertInfo { id: agent.into(), name: if device.is_empty() { "Microsoft 365".into() } else { device }, ip: String::new() },
        manager: None,
        decoder: None,
        full_log: format!("{title}: {}", s(&r["description"])),
        decoded: siem_core::DecodedFields {
            decoder_name: "microsoft_graph".into(),
            src_ip: ip,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            user,
            program_name: None,
            process_id: None,
            file_path: None,
            action: None,
            status: r["status"].as_str().map(String::from),
            extra: HashMap::new(),
        },
        location: "microsoft:alerts".into(),
        data,
    }
}

// ───────────────────────────── polling ─────────────────────────────

/// Ids sent in the overlap window, per (client, source).
/// shortcut: kept in memory, so a restart can send the last LAG_MINUTES again (duplicates, never gaps); store them if that matters.
pub(crate) fn seen() -> &'static Mutex<HashMap<(String, String), HashMap<String, DateTime<Utc>>>> {
    static S: std::sync::OnceLock<Mutex<HashMap<(String, String), HashMap<String, DateTime<Utc>>>>> = std::sync::OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The records of one source from its cursor on, new ones only. Returns (records, new cursor).
async fn read_source(bearer: &str, key: &(String, String), path: &str, field: &str, cursor: Option<DateTime<Utc>>) -> Result<(Vec<Value>, DateTime<Utc>), String> {
    let now = Utc::now();
    let floor = now - ChronoDuration::hours(FIRST_HOURS);
    let cursor = cursor.unwrap_or(floor).max(floor);
    let mut url = first_url(path, field, cursor - ChronoDuration::minutes(LAG_MINUTES));
    let mut out = Vec::new();
    let mut newest = cursor;
    let mut ids: Vec<(String, DateTime<Utc>)> = Vec::new();
    let mut pages = 0;
    let sent: HashSet<String> = seen().lock().unwrap().get(key).map(|m| m.keys().cloned().collect()).unwrap_or_default();
    loop {
        let page = get(&url, bearer).await?;
        for r in page["value"].as_array().into_iter().flatten() {
            let id = s(&r["id"]);
            let t = r[field].as_str().and_then(parse_time).unwrap_or(now);
            if id.is_empty() || sent.contains(&id) || ids.iter().any(|(i, _)| *i == id) {
                continue;
            }
            newest = newest.max(t);
            ids.push((id, t));
            out.push(r.clone());
        }
        pages += 1;
        match page["@odata.nextLink"].as_str() {
            Some(next) if pages < MAX_PAGES => url = next.to_string(),
            _ => break,
        }
    }
    let mut g = seen().lock().unwrap();
    let m = g.entry(key.clone()).or_default();
    m.extend(ids);
    let keep_from = newest - ChronoDuration::minutes(LAG_MINUTES + 5);
    m.retain(|_, t| *t >= keep_from);
    Ok((out, newest))
}

/// One run for one client: every source, its state saved.
async fn run(state: &AppState, cfg: &Config) {
    let tenant = &cfg.tenant_id;
    let agent = agent_id(tenant);
    crate::log_intake::register_entry(state, &agent, "Microsoft 365", tenant, "Microsoft 365 (Graph)");
    let before: HashMap<String, SourceState> = states(state, tenant).await.into_iter().map(|s| (s.source.clone(), s)).collect();
    let bearer = token(&cfg.azure_tenant, &cfg.client_id, &crate::secrets::open(&cfg.secret)).await;
    for (path, field, location) in SOURCES {
        let prev = before.get(location);
        let mut st = prev.cloned().unwrap_or(SourceState { tenant_id: tenant.clone(), source: location.into(), cursor: String::new(), last_run: 0, last_ok: 0, last_error: String::new(), fetched: 0, updated_at: 0 });
        st.last_run = now_secs();
        st.updated_at = now_secs();
        let res = match &bearer {
            Ok(b) => read_source(b, &(tenant.clone(), location.into()), path, field, parse_time(&st.cursor)).await,
            Err(e) => Err(e.clone()),
        };
        match res {
            Ok((records, cursor)) => {
                st.cursor = cursor.to_rfc3339_opts(SecondsFormat::Secs, true);
                st.last_ok = now_secs();
                st.last_error.clear();
                st.fetched += records.len() as u64;
                if location == "alerts" {
                    if !records.is_empty() {
                        let alerts: Vec<siem_core::Alert> = records.iter().map(|r| crate::tenancy::tag_alert(defender_alert(r, &agent), tenant)).collect();
                        let js = alerts.iter().map(|a| serde_json::to_value(a).unwrap_or_default()).collect();
                        crate::provigil_manager::deliver(state, alerts, js).await;
                    }
                } else if !records.is_empty() {
                    let vs = records.iter().map(|r| event(r, location, field, &agent)).collect();
                    crate::provigil_manager::on_events(state.clone(), vs).await;
                }
            }
            Err(e) => {
                tracing::warn!("microsoft connector of '{tenant}', {location}: {e}");
                st.last_error = e;
            }
        }
        if let Err(e) = insert(state, "ms_connector_state", &st).await {
            tracing::warn!("microsoft connector state not saved: {e}");
        }
    }
    crate::ms_activity::run_o365(state, cfg, &agent, &before).await;
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        loop {
            if state.db.is_connected() {
                let cfgs: Vec<Config> = state.db.main().query("SELECT ?fields FROM ms_connectors FINAL WHERE enabled = 1").fetch_all().await.unwrap_or_default();
                for c in cfgs.iter().filter(|c| crate::log_intake::has_siem(&state, &c.tenant_id)) {
                    run(&state, c).await;
                }
            }
            tokio::time::sleep(POLL).await;
        }
    });
}

// ───────────────────────────── API ─────────────────────────────

fn may_manage(ctx: &AuthCtx) -> bool {
    ctx.is_super() || ctx.role == "tenant_admin"
}

fn refuse() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": "Only tenant admins manage connectors" }))).into_response()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

/// `GET /api/siem/connectors/microsoft`: the settings (never the secret) and each source's state.
pub async fn get_config(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    if !may_manage(&ctx) {
        return refuse();
    }
    let tenant = ctx.scope();
    let c = config(&state, &tenant).await.filter(|c| !c.client_id.is_empty());
    let sources: Vec<Value> = states(&state, &tenant)
        .await
        .into_iter()
        .map(|s| json!({ "source": s.source, "cursor": s.cursor, "last_run": s.last_run, "last_ok": s.last_ok, "last_error": s.last_error, "fetched": s.fetched }))
        .collect();
    Json(json!({
        "configured": c.is_some(),
        "azure_tenant": c.as_ref().map(|c| c.azure_tenant.clone()).unwrap_or_default(),
        "client_id": c.as_ref().map(|c| c.client_id.clone()).unwrap_or_default(),
        "has_secret": c.as_ref().is_some_and(|c| !c.secret.is_empty()),
        "enabled": c.as_ref().is_some_and(|c| c.enabled == 1),
        "agent_id": agent_id(&tenant),
        "sources": sources,
        "permissions": ["AuditLog.Read.All", "SecurityAlert.Read.All", "ActivityFeed.Read (Office 365 Management APIs, for Exchange / SharePoint audit)"],
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct Put {
    azure_tenant: String,
    client_id: String,
    /// Empty keeps the stored one.
    #[serde(default)]
    client_secret: String,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

/// The settings a request gives, the stored secret filling an empty one.
async fn settings(state: &AppState, tenant: &str, r: &Put) -> Result<(String, String, String), Response> {
    let (az, id) = (r.azure_tenant.trim(), r.client_id.trim());
    if !valid_azure_tenant(az) {
        return Err(bad("the directory (tenant) id must be a GUID or a domain"));
    }
    if !valid_guid(id) {
        return Err(bad("the application (client) id must be a GUID"));
    }
    let secret = if r.client_secret.trim().is_empty() {
        let stored = config(state, tenant).await.map(|c| c.secret).unwrap_or_default();
        crate::secrets::open(&stored)
    } else {
        r.client_secret.trim().to_string()
    };
    if secret.is_empty() {
        return Err(bad("a client secret is required"));
    }
    Ok((az.to_string(), id.to_string(), secret))
}

/// `PUT /api/siem/connectors/microsoft` `{azure_tenant, client_id, client_secret?, enabled?}`
pub async fn put_config(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(r): Json<Put>) -> Response {
    if !may_manage(&ctx) {
        return refuse();
    }
    let tenant = ctx.scope();
    let (az, id, secret) = match settings(&state, &tenant, &r).await {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let sealed = crate::secrets::seal(&secret);
    let row = Config { tenant_id: tenant.clone(), azure_tenant: az, client_id: id, secret: sealed, enabled: r.enabled as u8, updated_by: ctx.username.clone(), updated_at: now_secs() };
    if let Err(e) = insert(&state, "ms_connectors", &row).await {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response();
    }
    tracing::info!("microsoft connector of '{tenant}' saved by {} (enabled: {})", ctx.username, r.enabled);
    if r.enabled {
        // the first read now, not in up to 5 minutes
        let st = state.clone();
        tokio::spawn(async move { run(&st, &row).await });
    }
    Json(json!({ "status": "ok" })).into_response()
}

/// `DELETE /api/siem/connectors/microsoft`: stopped, and the credentials forgotten.
pub async fn delete_config(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    if !may_manage(&ctx) {
        return refuse();
    }
    let row = Config { tenant_id: ctx.scope(), azure_tenant: String::new(), client_id: String::new(), secret: String::new(), enabled: 0, updated_by: ctx.username.clone(), updated_at: now_secs() };
    match insert(&state, "ms_connectors", &row).await {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response(),
    }
}

/// `POST /api/siem/connectors/microsoft/test` (same body as PUT): sign-in and one record of each
/// source, nothing stored.
pub async fn test(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(r): Json<Put>) -> Response {
    if !may_manage(&ctx) {
        return refuse();
    }
    let (az, id, secret) = match settings(&state, &ctx.scope(), &r).await {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let bearer = match token(&az, &id, &secret).await {
        Ok(b) => b,
        Err(e) => return Json(json!({ "ok": false, "sign_in": e, "sources": [] })).into_response(),
    };
    let mut sources = Vec::new();
    for (path, _, location) in SOURCES {
        let res = get(&format!("{}/{path}?$top=1", graph_url()), &bearer).await;
        sources.push(json!({ "source": location, "ok": res.is_ok(), "error": res.err().unwrap_or_default() }));
    }
    let ok = sources.iter().all(|s| s["ok"] == true);
    Json(json!({ "ok": ok, "sign_in": "ok", "sources": sources })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids() {
        assert!(valid_azure_tenant("contoso.onmicrosoft.com"));
        assert!(valid_azure_tenant("72f988bf-86f1-41af-91ab-2d7cd011db47"));
        assert!(!valid_azure_tenant("x/../common"));
        assert!(!valid_azure_tenant("a?b"));
        assert!(!valid_azure_tenant(""));
        assert!(valid_guid("72f988bf-86f1-41af-91ab-2d7cd011db47"));
        assert!(!valid_guid("abc"));
    }

    #[test]
    fn sign_in_event() {
        let r = json!({ "id": "1", "createdDateTime": "2026-12-08T10:00:00Z", "userPrincipalName": "ann@contoso.com", "appDisplayName": "Office 365",
                        "ipAddress": "203.0.113.7", "clientAppUsed": "Browser", "location": { "countryOrRegion": "NL" },
                        "status": { "errorCode": 50126, "failureReason": "Invalid username or password" } });
        let v = event(&r, "signinlogs", "createdDateTime", "ms365-x");
        assert_eq!(v["location"], "microsoft:signinlogs");
        assert_eq!(v["data"]["srcip"], "203.0.113.7");
        assert_eq!(v["data"]["dstuser"], "ann@contoso.com");
        assert_eq!(v["data"]["microsoft"]["source"], "signinlogs");
        assert_eq!(v["timestamp"], "2026-12-08T10:00:00.000+0000");
        assert!(v["full_log"].as_str().unwrap().contains("failure 50126"));
    }

    #[test]
    fn defender_alert_maps() {
        let r = json!({ "id": "da1", "title": "Suspicious PowerShell", "severity": "high", "status": "new", "category": "Execution",
                        "createdDateTime": "2026-12-08T10:00:00Z", "mitreTechniques": ["T1059.001"], "serviceSource": "microsoftDefenderForEndpoint",
                        "evidence": [{ "deviceDnsName": "pc1.contoso.com" }, { "userAccount": { "userPrincipalName": "ann@contoso.com" } }] });
        let a = defender_alert(&r, "ms365-x");
        assert_eq!(a.rule.level, 12);
        assert!((940_000..950_000).contains(&a.rule.id));
        assert_eq!(a.agent.name, "pc1.contoso.com");
        assert_eq!(a.decoded.user.as_deref(), Some("ann@contoso.com"));
        assert_eq!(a.rule.mitre.unwrap().id, "T1059.001");
    }

    /// A Graph and login stand-in: token, two pages of sign-ins, then the overlap read again.
    #[tokio::test]
    async fn pages_and_skips_sent_ids() {
        use axum::routing::{get as aget, post};
        let t = |m: i64| graph_time(Utc::now() - ChronoDuration::minutes(m));
        let (ta, tb) = (t(10), t(5));
        let newest = tb.clone();
        let app = axum::Router::new()
            .route("/login/:t/oauth2/v2.0/token", post(|| async { Json(json!({ "access_token": "tok" })) }))
            .route(
                "/graph/auditLogs/signIns",
                aget(move |q: axum::extract::RawQuery| async move {
                    if q.0.unwrap_or_default().contains("skiptoken") {
                        Json(json!({ "value": [{ "id": "b", "createdDateTime": tb }] }))
                    } else {
                        Json(json!({ "value": [{ "id": "a", "createdDateTime": ta }], "@odata.nextLink": format!("{}/auditLogs/signIns?$skiptoken=1", graph_url()) }))
                    }
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        std::env::set_var("MS_GRAPH_URL", format!("http://{addr}/graph"));
        std::env::set_var("MS_LOGIN_URL", format!("http://{addr}/login"));
        let b = token("contoso.com", "id", "secret").await.unwrap();
        assert_eq!(b, "tok");
        let key = ("t".to_string(), "signinlogs".to_string());
        let start = Some(Utc::now() - ChronoDuration::minutes(20));
        let (recs, cur) = read_source(&b, &key, "auditLogs/signIns", "createdDateTime", start).await.unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(graph_time(cur), newest, "the cursor is the newest record");
        let (again, _) = read_source(&b, &key, "auditLogs/signIns", "createdDateTime", start).await.unwrap();
        assert!(again.is_empty(), "ids already sent are skipped");
    }
}
