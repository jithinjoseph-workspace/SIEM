//! Threat intel exchange (specs/intel-exchange.md):
//! * TAXII 2.1 client: a tenant admin adds collections (URL of the collection, user / password
//!   or API key, sealed); every hour new objects (`added_after`) are read and their indicators
//!   (STIX patterns and observables) join the client's watchlist, grouped by feed name.
//! * TAXII 2.1 server: the client's watchlist as one read-only collection at `/api/taxii2/`,
//!   for partners' TAXII clients; HTTP Basic, user = client id, password = a share token
//!   (stored as SHA-256; shown once when made).
//! * Report import: a PDF, text / HTML report or STIX bundle → its indicators (refanged; private
//!   addresses and file names left out) for the analyst to review, then added in bulk.
//!
//! `GET|PUT /api/v1/siem/intel/taxii` (feeds and sharing; PUT tenant admin),
//! `POST /api/v1/siem/intel/taxii/poll`, `POST /api/v1/siem/intel/taxii/share-token`,
//! `POST /api/v1/siem/intel/import/preview` `{filename, content_base64}`,
//! `POST /api/v1/siem/intel/import` `{values, group}`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use provigil_common::modules::THREAT_INTEL;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::tenancy::{self, AuthCtx};
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_taxii_settings (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";
const SETTINGS_ID: &str = "taxii";
const TAXII: &str = "application/taxii+json;version=2.1";
const MAX_IMPORT: usize = 20_000;
const COLLECTION_ID: &str = "4f2a6b6e-7c1d-4d8e-9c55-70726f766967";

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Feed {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// https://host/api-root/collections/<id>/
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    /// sealed; never returned
    #[serde(default)]
    pub password: String,
    /// sent as `Authorization: Bearer` when set (sealed)
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub added_after: String,
    #[serde(default)]
    pub last_poll: i64,
    #[serde(default)]
    pub last_added: u64,
    #[serde(default)]
    pub last_error: String,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Settings {
    #[serde(default)]
    pub feeds: Vec<Feed>,
    #[serde(default)]
    pub share: bool,
    /// SHA-256 of the share token, hex
    #[serde(default)]
    pub share_hash: String,
    #[serde(default)]
    pub share_hint: String,
}

// ───────────────────────── indicators ─────────────────────────

fn re(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).expect("regex"))
}

/// The values a STIX pattern compares: `[ipv4-addr:value = '1.2.3.4' OR file:hashes.'SHA-256' = '…']`.
pub fn pattern_values(pattern: &str) -> Vec<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?i)(ipv4-addr|ipv6-addr|domain-name|url|file:hashes\.[^=\s]+|file:hashes\s*\.\s*'[^']+')(?::value)?\s*=\s*'([^']+)'")
        .captures_iter(pattern)
        .filter_map(|c| {
            let v = c[2].to_string();
            if c[1].eq_ignore_ascii_case("url") { host_of(&v) } else { Some(v) }
        })
        .collect()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|x| x.0).unwrap_or(host);
    (!host.is_empty()).then(|| host.trim_matches(['[', ']']).to_lowercase())
}

/// Indicators of STIX objects: `indicator` patterns and observables (ipv4-addr, domain-name, url, file).
pub fn stix_values(objects: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for o in objects {
        let s = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("");
        match s("type") {
            "indicator" if s("pattern_type").is_empty() || s("pattern_type") == "stix" => out.extend(pattern_values(s("pattern"))),
            "ipv4-addr" | "ipv6-addr" | "domain-name" => out.push(s("value").into()),
            "url" => out.extend(host_of(s("value"))),
            "file" => out.extend(o.get("hashes").and_then(Value::as_object).into_iter().flat_map(|h| h.values().filter_map(|v| v.as_str().map(String::from)))),
            _ => {}
        }
    }
    out
}

/// "hxxp://evil[.]com" → "http://evil.com".
pub fn refang(t: &str) -> String {
    t.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".").replace("(dot)", ".")
        .replace("[:]", ":").replace("hxxp", "http").replace("hXXp", "http").replace("[@]", "@")
}

fn public_ip(v: &str) -> bool {
    match v.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_documentation() || a.is_unspecified() || a.is_broadcast() || a.octets()[0] >= 224),
        Ok(IpAddr::V6(a)) => !(a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80),
        Err(_) => false,
    }
}

/// File-name endings and common domains that reports mention but are not indicators.
const NOT_DOMAINS: [&str; 26] = [
    "exe", "dll", "sys", "bat", "ps1", "vbs", "js", "jar", "zip", "rar", "7z", "doc", "docx", "xls", "xlsx", "pdf", "txt", "log", "tmp", "dat", "bin", "lnk", "hta", "msi", "iso", "png",
];
const BENIGN: [&str; 10] = ["microsoft.com", "google.com", "github.com", "mitre.org", "twitter.com", "x.com", "linkedin.com", "virustotal.com", "windows.com", "apple.com"];

/// Indicators in report text: public IPs, MD5 / SHA-1 / SHA-256, domains (also from URLs).
pub fn text_values(text: &str) -> Vec<String> {
    static IP: OnceLock<Regex> = OnceLock::new();
    static HASH: OnceLock<Regex> = OnceLock::new();
    static DOM: OnceLock<Regex> = OnceLock::new();
    let t = refang(text);
    let mut out = BTreeSet::new();
    for m in re(&IP, r"\b(?:\d{1,3}\.){3}\d{1,3}\b").find_iter(&t) {
        if public_ip(m.as_str()) {
            out.insert(m.as_str().to_string());
        }
    }
    for m in re(&HASH, r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b").find_iter(&t) {
        out.insert(m.as_str().to_lowercase());
    }
    for m in re(&DOM, r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b").find_iter(&t) {
        let d = m.as_str().to_lowercase();
        let tld = d.rsplit('.').next().unwrap_or("");
        if NOT_DOMAINS.contains(&tld) || BENIGN.iter().any(|b| d == *b || d.ends_with(&format!(".{b}"))) {
            continue;
        }
        out.insert(d);
    }
    out.into_iter().collect()
}

/// A file's indicators: STIX bundle (JSON), PDF, or text / HTML.
pub fn file_values(filename: &str, bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.starts_with(b"%PDF") || filename.to_lowercase().ends_with(".pdf") {
        let text = pdf_extract::extract_text_from_mem(bytes).map_err(|e| format!("Could not read the PDF: {e}"))?;
        return Ok(text_values(&text));
    }
    let text = String::from_utf8_lossy(bytes);
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        if let Some(objs) = v.get("objects").and_then(Value::as_array) {
            let mut l: Vec<String> = stix_values(objs);
            l.sort();
            l.dedup();
            return Ok(l);
        }
    }
    Ok(text_values(&text))
}

// ───────────────────────── storage ─────────────────────────

pub async fn load(state: &AppState, tenant: &str) -> Settings {
    let rows = state.db.tenant_client(tenant).query("SELECT doc FROM siem_taxii_settings FINAL WHERE id = ? LIMIT 1").bind(SETTINGS_ID).fetch_all::<String>().await.unwrap_or_default();
    rows.first().and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default()
}

async fn store(state: &AppState, tenant: &str, s: &Settings) -> Result<(), String> {
    state.db.tenant_client(tenant)
        .query("INSERT INTO siem_taxii_settings (id, doc, version) VALUES (?, ?, ?)")
        .bind(SETTINGS_ID)
        .bind(serde_json::to_string(s).unwrap_or_default())
        .bind(chrono::Utc::now().timestamp_micros().max(0) as u64)
        .execute().await.map_err(|e| e.to_string())
}

// ───────────────────────── TAXII client ─────────────────────────

fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(60)).build().expect("http client"))
}

/// Reads new objects of one collection; returns (indicators, newest date added).
async fn poll_feed(f: &Feed) -> Result<(Vec<String>, String), String> {
    let base = format!("{}/objects/", f.url.trim_end_matches('/').trim_end_matches("/objects"));
    let (mut values, mut newest, mut next) = (Vec::new(), f.added_after.clone(), None::<String>);
    for _ in 0..100 {
        let mut req = http().get(&base).header("Accept", TAXII);
        if !f.added_after.is_empty() {
            req = req.query(&[("added_after", &f.added_after)]);
        }
        if let Some(n) = &next {
            req = req.query(&[("next", n)]);
        }
        if !f.api_key.is_empty() {
            req = req.bearer_auth(provigil_common::secrets::open(&f.api_key));
        } else if !f.username.is_empty() {
            req = req.basic_auth(&f.username, Some(provigil_common::secrets::open(&f.password)));
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        let last = resp.headers().get("X-TAXII-Date-Added-Last").and_then(|v| v.to_str().ok()).map(String::from);
        let env: Value = resp.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        values.extend(stix_values(env["objects"].as_array().map(Vec::as_slice).unwrap_or_default()));
        if let Some(l) = last.filter(|l| *l > newest) {
            newest = l;
        }
        match (env["more"].as_bool(), env["next"].as_str()) {
            (Some(true), Some(n)) => next = Some(n.to_string()),
            _ => break,
        }
    }
    Ok((values, newest))
}

pub async fn poll_tenant(state: &AppState, tenant: &str) -> Result<u64, String> {
    let mut s = load(state, tenant).await;
    let mut total = 0;
    for f in s.feeds.iter_mut().filter(|f| f.enabled) {
        f.last_poll = chrono::Utc::now().timestamp();
        match poll_feed(f).await {
            Ok((values, newest)) => {
                let n = crate::intel::add_many(state, tenant, &values, &f.name, &format!("TAXII {}", f.name)).await? as u64;
                f.last_added = n;
                f.added_after = newest;
                f.last_error.clear();
                total += n;
            }
            Err(e) => f.last_error = e,
        }
    }
    store(state, tenant, &s).await?;
    Ok(total)
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            for t in crate::predictions::tenant_ids(&state) {
                if crate::licence::client_has(&state, &t, THREAT_INTEL) && load(&state, &t).await.feeds.iter().any(|f| f.enabled) {
                    if let Err(e) = poll_tenant(&state, &t).await {
                        tracing::warn!("TAXII poll for {t}: {e}");
                    }
                }
            }
        }
    });
}

// ───────────────────────── console API ─────────────────────────

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

fn public(s: &Settings) -> Value {
    let feeds: Vec<Value> = s.feeds.iter().map(|f| {
        let mut v = serde_json::to_value(f).unwrap_or_default();
        v["password_set"] = json!(!f.password.is_empty());
        v["api_key_set"] = json!(!f.api_key.is_empty());
        v["password"] = json!("");
        v["api_key"] = json!("");
        v
    }).collect();
    json!({ "feeds": feeds, "share": s.share, "share_token_set": !s.share_hash.is_empty(), "share_hint": s.share_hint,
            "share_url": "/api/taxii2/", "collection_id": COLLECTION_ID })
}

/// `GET /api/v1/siem/intel/taxii`
pub async fn get_settings(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    Json(json!({ "status": "ok", "settings": public(&load(&state, &ctx.scope()).await) })).into_response()
}

#[derive(Deserialize)]
pub struct PutSettings {
    feeds: Vec<Feed>,
    share: bool,
}

/// `PUT /api/v1/siem/intel/taxii`: feeds (empty secrets keep the stored ones) and sharing on/off.
pub async fn put_settings(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<PutSettings>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let mut s = load(&state, &tenant).await;
    let mut feeds = Vec::new();
    for mut f in b.feeds.into_iter().take(50) {
        f.url = f.url.trim().to_string();
        if !f.url.starts_with("https://") && !f.url.starts_with("http://") {
            return err(StatusCode::BAD_REQUEST, format!("'{}': the collection address must start with https://", f.name));
        }
        if f.name.trim().is_empty() {
            return err(StatusCode::BAD_REQUEST, "Every feed needs a name");
        }
        let old = s.feeds.iter().find(|o| !f.id.is_empty() && o.id == f.id).cloned().unwrap_or_default();
        if f.id.is_empty() {
            f.id = uuid::Uuid::new_v4().to_string();
        }
        f.password = if f.password.is_empty() { old.password } else { provigil_common::secrets::seal(&f.password) };
        f.api_key = if f.api_key.is_empty() { old.api_key } else { provigil_common::secrets::seal(&f.api_key) };
        // the poll position stays unless the address changed
        if old.url == f.url {
            (f.added_after, f.last_poll, f.last_added, f.last_error) = (old.added_after, old.last_poll, old.last_added, old.last_error);
        } else {
            (f.added_after, f.last_error) = (String::new(), String::new());
        }
        feeds.push(f);
    }
    s.feeds = feeds;
    s.share = b.share;
    match store(&state, &tenant, &s).await {
        Ok(()) => Json(json!({ "status": "ok", "settings": public(&s) })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// `POST /api/v1/siem/intel/taxii/poll`
pub async fn post_poll(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    match poll_tenant(&state, &tenant).await {
        Ok(n) => Json(json!({ "status": "ok", "added": n, "settings": public(&load(&state, &tenant).await) })).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, e),
    }
}

fn sha_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// `POST /api/v1/siem/intel/taxii/share-token`: a new share token, shown once.
pub async fn post_share_token(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let token: String = {
        use rand::Rng;
        let b: [u8; 24] = rand::thread_rng().gen();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    };
    let mut s = load(&state, &tenant).await;
    s.share_hash = sha_hex(&token);
    s.share_hint = token.chars().take(4).collect();
    match store(&state, &tenant, &s).await {
        Ok(()) => Json(json!({ "status": "ok", "username": tenancy::normalize_tenant(&tenant), "token": token })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

#[derive(Deserialize)]
pub struct ImportFile {
    filename: String,
    content_base64: String,
}

/// `POST /api/v1/siem/intel/import/preview`: the indicators in a report or STIX bundle.
pub async fn post_import_preview(Extension(_ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<ImportFile>) -> Response {
    let bytes = match base64::engine::general_purpose::STANDARD.decode(b.content_base64.trim()) {
        Ok(v) if v.len() <= 50 << 20 => v,
        Ok(_) => return err(StatusCode::PAYLOAD_TOO_LARGE, "At most 50 MB"),
        Err(_) => return err(StatusCode::BAD_REQUEST, "The file is not base64"),
    };
    // PDF parsing is CPU work
    let name = b.filename.clone();
    match tokio::task::spawn_blocking(move || std::panic::catch_unwind(|| file_values(&name, &bytes))).await {
        Ok(Ok(Ok(mut v))) => {
            let total = v.len();
            v.truncate(MAX_IMPORT);
            Json(json!({ "status": "ok", "total": total, "values": v })).into_response()
        }
        Ok(Ok(Err(e))) => err(StatusCode::BAD_REQUEST, e),
        _ => err(StatusCode::BAD_REQUEST, "Could not read the file"),
    }
}

#[derive(Deserialize)]
pub struct ImportValues {
    values: Vec<String>,
    #[serde(default)]
    group: String,
}

/// `POST /api/v1/siem/intel/import`: adds the reviewed indicators to the watchlist.
pub async fn post_import(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<ImportValues>) -> Response {
    if b.values.len() > MAX_IMPORT {
        return err(StatusCode::BAD_REQUEST, format!("At most {MAX_IMPORT} indicators at a time"));
    }
    match crate::intel::add_many(&state, &ctx.scope(), &b.values, b.group.trim(), &ctx.username).await {
        Ok(n) => Json(json!({ "status": "ok", "added": n })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

// ───────────────────────── TAXII server ─────────────────────────

fn taxii(code: StatusCode, v: Value) -> Response {
    (code, [("Content-Type", TAXII)], v.to_string()).into_response()
}

fn taxii_err(code: StatusCode, title: &str) -> Response {
    taxii(code, json!({ "title": title }))
}

/// HTTP Basic: user = client id, password = its share token. The tenant when it is right.
async fn share_auth(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    let denied = || {
        let mut r = taxii_err(StatusCode::UNAUTHORIZED, "Authentication required");
        r.headers_mut().insert("WWW-Authenticate", "Basic realm=\"ProVigil TAXII\"".parse().expect("header"));
        r
    };
    let (user, pass) = headers.get("Authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim()).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.split_once(':').map(|(u, p)| (u.to_string(), p.to_string())))
        .ok_or_else(denied)?;
    let tenant = tenancy::normalize_tenant(&user);
    let known = tenant == tenancy::DEFAULT_TENANT || state.tenants.read().unwrap().iter().any(|t| t.active && tenancy::normalize_tenant(&t.id) == tenant);
    if !known {
        return Err(denied());
    }
    if !crate::licence::client_has(state, &tenant, THREAT_INTEL) {
        return Err(taxii_err(StatusCode::FORBIDDEN, "Threat Intelligence is not part of this organisation's licence"));
    }
    let s = load(state, &tenant).await;
    if !s.share || s.share_hash.is_empty() || sha_hex(&pass) != s.share_hash {
        return Err(denied());
    }
    Ok(tenant)
}

fn collection() -> Value {
    json!({ "id": COLLECTION_ID, "title": "ProVigil watchlist", "description": "Indicators this organisation watches for.",
            "can_read": true, "can_write": false, "media_types": ["application/stix+json;version=2.1"] })
}

/// `GET /api/taxii2/`
pub async fn taxii_discovery(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = share_auth(&state, &headers).await {
        return r;
    }
    taxii(StatusCode::OK, json!({ "title": "ProVigil TAXII", "api_roots": ["/api/taxii2/root/"], "default": "/api/taxii2/root/" }))
}

/// `GET /api/taxii2/root/`
pub async fn taxii_root(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = share_auth(&state, &headers).await {
        return r;
    }
    taxii(StatusCode::OK, json!({ "title": "ProVigil", "versions": [TAXII], "max_content_length": 10_485_760 }))
}

/// `GET /api/taxii2/root/collections/`
pub async fn taxii_collections(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = share_auth(&state, &headers).await {
        return r;
    }
    taxii(StatusCode::OK, json!({ "collections": [collection()] }))
}

/// `GET /api/taxii2/root/collections/:id/`
pub async fn taxii_collection(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = share_auth(&state, &headers).await {
        return r;
    }
    if id != COLLECTION_ID {
        return taxii_err(StatusCode::NOT_FOUND, "No such collection");
    }
    taxii(StatusCode::OK, collection())
}

fn stamp(secs: u64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0).unwrap_or_default().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// A watchlist entry as a STIX 2.1 indicator.
pub fn indicator(w: &crate::intel::Watched) -> Value {
    let pattern = match w.kind.as_str() {
        "ip" if w.value.contains(':') => format!("[ipv6-addr:value = '{}']", w.value),
        "ip" => format!("[ipv4-addr:value = '{}']", w.value),
        "hash" => {
            let algo = match w.value.len() { 32 => "MD5", 40 => "SHA-1", _ => "SHA-256" };
            format!("[file:hashes.'{algo}' = '{}']", w.value)
        }
        _ => format!("[domain-name:value = '{}']", w.value),
    };
    let t = stamp(w.added_at);
    let mut v = json!({ "type": "indicator", "spec_version": "2.1", "id": format!("indicator--{}", w.id), "created": t, "modified": t,
        "name": w.value, "pattern": pattern, "pattern_type": "stix", "valid_from": t, "indicator_types": ["malicious-activity"] });
    if !w.group.is_empty() {
        v["labels"] = json!([w.group]);
    }
    v
}

#[derive(Deserialize)]
pub struct ObjectsQuery {
    added_after: Option<String>,
    limit: Option<usize>,
    next: Option<String>,
}

/// `GET /api/taxii2/root/collections/:id/objects/`
pub async fn taxii_objects(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<ObjectsQuery>) -> Response {
    let tenant = match share_auth(&state, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if id != COLLECTION_ID {
        return taxii_err(StatusCode::NOT_FOUND, "No such collection");
    }
    let after = q.added_after.as_deref().and_then(|a| chrono::DateTime::parse_from_rfc3339(a).ok()).map(|d| d.timestamp().max(0) as u64).unwrap_or(0);
    let list: Vec<_> = crate::intel::watched_of(&tenant).into_iter().filter(|w| w.added_at > after).collect();
    let skip = q.next.as_deref().and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
    let limit = q.limit.unwrap_or(1000).clamp(1, 10_000);
    let page: Vec<_> = list.iter().skip(skip).take(limit).collect();
    let more = skip + page.len() < list.len();
    let mut body = json!({ "more": more, "objects": page.iter().map(|w| indicator(w)).collect::<Vec<_>>() });
    if more {
        body["next"] = json!((skip + page.len()).to_string());
    }
    let mut r = taxii(StatusCode::OK, body);
    if let (Some(f), Some(l)) = (page.first(), page.last()) {
        r.headers_mut().insert("X-TAXII-Date-Added-First", stamp(f.added_at).parse().expect("header"));
        r.headers_mut().insert("X-TAXII-Date-Added-Last", stamp(l.added_at).parse().expect("header"));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stix_patterns_and_observables() {
        assert_eq!(pattern_values("[ipv4-addr:value = '198.51.100.7'] OR [domain-name:value = 'evil.example']"), ["198.51.100.7", "evil.example"]);
        assert_eq!(pattern_values("[file:hashes.'SHA-256' = 'aa11'] AND [url:value = 'https://bad.example:8443/x?y']"), ["aa11", "bad.example"]);
        let objs = vec![json!({"type": "ipv4-addr", "value": "203.0.113.5"}), json!({"type": "file", "hashes": {"MD5": "d41d8cd98f00b204e9800998ecf8427e"}}),
                        json!({"type": "indicator", "pattern_type": "sigma", "pattern": "x"}), json!({"type": "malware", "name": "x"})];
        assert_eq!(stix_values(&objs), ["203.0.113.5", "d41d8cd98f00b204e9800998ecf8427e"]);
    }

    #[test]
    fn report_text() {
        let t = "C2 at hxxps://update-check[.]xyz/a and 45.155.205[.]233, internal 10.0.0.5, dropped loader.exe \
                 (see https://learn.microsoft.com). SHA256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        let v = text_values(t);
        assert!(v.contains(&"update-check.xyz".to_string()), "{v:?}");
        assert!(v.contains(&"45.155.205.233".to_string()));
        assert!(v.contains(&"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()));
        assert!(!v.iter().any(|x| x == "10.0.0.5" || x == "loader.exe" || x.ends_with("microsoft.com")), "{v:?}");
    }

    /// A crafted PDF (objects nested 100,000 deep) is an error or an empty report, not a crash of
    /// the whole server (lopdf before 0.42).
    #[test]
    fn deeply_nested_pdf() {
        let mut p = String::from("%PDF-1.4\n");
        let mut at = vec![];
        for o in ["<</Type/Catalog/Pages 2 0 R>>".to_string(), "<</Type/Pages/Kids[]/Count 0>>".into(), format!("{}{}", "[".repeat(100_000), "]".repeat(100_000))] {
            at.push(p.len());
            p += &format!("{} 0 obj\n{o}\nendobj\n", at.len());
        }
        let xref = p.len();
        p += "xref\n0 4\n0000000000 65535 f \n";
        at.iter().for_each(|a| p += &format!("{a:010} 00000 n \n"));
        p += &format!("trailer\n<</Size 4/Root 1 0 R>>\nstartxref\n{xref}\n%%EOF\n");
        assert!(file_values("r.pdf", p.as_bytes()).unwrap_or_default().is_empty());
    }

    #[test]
    fn pdf_report() {
        let mut p = crate::pdf::Pdf::new("test");
        p.title("Campaign report", "");
        p.paragraph("The actor used 45.155.205.233 and update-check[.]xyz for command and control.");
        let v = file_values("r.pdf", &p.finish()).unwrap();
        assert!(v.contains(&"45.155.205.233".to_string()) && v.contains(&"update-check.xyz".to_string()), "{v:?}");
    }

    #[test]
    fn indicator_round_trip() {
        let w = crate::intel::Watched { id: "0b1c".into(), kind: "hash".into(), value: "a".repeat(40), group: "apt-x".into(), added_by: "x".into(), added_at: 1_700_000_000 };
        let i = indicator(&w);
        assert_eq!(i["pattern"], format!("[file:hashes.'SHA-1' = '{}']", "a".repeat(40)));
        assert_eq!(i["valid_from"], "2023-11-14T22:13:20.000Z");
        assert_eq!(stix_values(&[i]), ["a".repeat(40)]);
        let bundle = json!({"type": "bundle", "objects": [{"type": "indicator", "pattern": "[ipv4-addr:value = '198.51.100.9']"}]}).to_string();
        assert_eq!(file_values("x.json", bundle.as_bytes()).unwrap(), ["198.51.100.9"]);
    }
}
