//! Custom connectors (specs/integrations-catalogue.md, plugin kit): a client admin describes an
//! HTTP JSON API (address, method, headers with sealed secrets, where the records are, a cursor,
//! the next-page link) and siem-api polls it on a schedule; each record goes through log intake
//! (Windows events → the Windows path, others → the client's parsers as one JSON line).
//! No customer code runs on the platform. Push sources use ingest keys and `POST /api/siem/ingest`.
//!
//! `GET|PUT /api/siem/connectors/custom`, `POST /api/siem/connectors/custom/test`,
//! `POST /api/siem/connectors/custom/:id/run`.

use std::time::Duration;

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::{self, AuthCtx};
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_custom_connectors (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";
const MAX_CONNECTORS: usize = 50;
const MAX_PAGES: usize = 20;
const MAX_RECORDS: usize = 50_000;
const MAX_RESPONSE: usize = 20 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Header {
    #[serde(default)]
    pub name: String,
    /// sealed when `secret`; a secret is never sent back to the console
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Connector {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    /// may hold `{cursor}`
    #[serde(default)]
    pub url: String,
    /// GET or POST
    #[serde(default)]
    pub method: String,
    /// POST body; may hold `{cursor}`
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub headers: Vec<Header>,
    /// dot path to the records array ("" = the response itself)
    #[serde(default)]
    pub records_path: String,
    /// dot path in a record whose largest value is the next `{cursor}`
    #[serde(default)]
    pub cursor_field: String,
    /// the first `{cursor}` value
    #[serde(default)]
    pub cursor_start: String,
    /// dot path in the response to the next page's full address
    #[serde(default)]
    pub next_page_path: String,
    #[serde(default)]
    pub every_minutes: u32,
    // state
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub last_run: i64,
    #[serde(default)]
    pub last_count: u64,
    #[serde(default)]
    pub last_error: String,
}

/// The value at a dot path (`a.b.0.c`).
pub(crate) fn at<'a>(v: &'a Value, path: &str) -> &'a Value {
    path.split('.').filter(|p| !p.is_empty()).fold(v, |v, p| match v {
        Value::Array(a) => p.parse::<usize>().ok().and_then(|i| a.get(i)).unwrap_or(&Value::Null),
        _ => &v[p],
    })
}

/// The records of a response body: JSON (records at `path`) or one JSON object per line.
pub(crate) fn records_of(body: &str, path: &str) -> Result<(Vec<Value>, Value), String> {
    match serde_json::from_str::<Value>(body) {
        Ok(v) => {
            let recs = match at(&v, path) {
                Value::Array(a) => a.clone(),
                Value::Null => Vec::new(),
                o => vec![o.clone()],
            };
            Ok((recs, v))
        }
        Err(e) => {
            let lines: Vec<Value> = body.lines().filter(|l| !l.trim().is_empty()).filter_map(|l| serde_json::from_str(l).ok()).collect();
            if lines.is_empty() && !body.trim().is_empty() {
                return Err(format!("the response is not JSON: {e}"));
            }
            Ok((lines, Value::Null))
        }
    }
}

/// The largest cursor value of the records (numbers compared as numbers, text as text).
pub(crate) fn next_cursor(recs: &[Value], field: &str, old: &str) -> String {
    let mut best = old.to_string();
    for r in recs {
        let v = match at(r, field) {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        let newer = match (v.parse::<f64>(), best.parse::<f64>()) {
            (Ok(a), Ok(b)) => a > b,
            _ => v > best,
        };
        if best.is_empty() || newer {
            best = v;
        }
    }
    best
}

fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    // no redirects: a redirect could lead past the address check
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(60)).redirect(reqwest::redirect::Policy::none()).build().expect("http client"))
}

/// Reads all new records (following next-page links); returns (records, next cursor).
async fn fetch(c: &Connector) -> Result<(Vec<Value>, String), String> {
    let cursor = if c.cursor.is_empty() { c.cursor_start.clone() } else { c.cursor.clone() };
    let enc: String = cursor.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    let mut url = c.url.replace("{cursor}", &enc);
    let mut all = Vec::new();
    for _ in 0..MAX_PAGES {
        provigil_common::soar::check_url(&url).await?;
        let mut req = if c.method.eq_ignore_ascii_case("POST") {
            http().post(&url).body(c.body.replace("{cursor}", &cursor)).header("Content-Type", "application/json")
        } else {
            http().get(&url)
        };
        req = req.header("Accept", "application/json");
        for h in &c.headers {
            let v = if h.secret { provigil_common::secrets::open(&h.value) } else { h.value.clone() };
            req = req.header(h.name.as_str(), v);
        }
        let resp = req.send().await.map_err(|e| format!("request failed: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > MAX_RESPONSE {
            return Err("the response is larger than 20 MB".into());
        }
        let text = String::from_utf8_lossy(&bytes);
        if !status.is_success() {
            return Err(format!("HTTP {status}: {}", text.chars().take(300).collect::<String>()));
        }
        let (recs, whole) = records_of(&text, &c.records_path)?;
        all.extend(recs);
        let next = at(&whole, &c.next_page_path).as_str().unwrap_or("").to_string();
        if c.next_page_path.is_empty() || next.is_empty() || all.len() >= MAX_RECORDS {
            break;
        }
        url = reqwest::Url::parse(&url).and_then(|u| u.join(&next)).map(|u| u.to_string()).map_err(|e| e.to_string())?;
    }
    all.truncate(MAX_RECORDS);
    let cur = if c.cursor_field.is_empty() { cursor } else { next_cursor(&all, &c.cursor_field, &cursor) };
    Ok((all, cur))
}

pub async fn load(state: &AppState, tenant: &str) -> Vec<Connector> {
    let rows = state.db.tenant_client(tenant).query("SELECT doc FROM siem_custom_connectors FINAL WHERE id = 'all' LIMIT 1")
        .fetch_all::<String>().await.unwrap_or_default();
    rows.first().and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default()
}

async fn store(state: &AppState, tenant: &str, cs: &[Connector]) -> Result<(), String> {
    state.db.tenant_client(tenant)
        .query("INSERT INTO siem_custom_connectors (id, doc, version) VALUES ('all', ?, ?)")
        .bind(serde_json::to_string(cs).unwrap_or_default())
        .bind(chrono::Utc::now().timestamp_micros().max(0) as u64)
        .execute().await.map_err(|e| e.to_string())
}

/// Runs one connector and returns it with its new state.
async fn run_one(state: &AppState, tenant: &str, mut c: Connector) -> Connector {
    c.last_run = chrono::Utc::now().timestamp();
    match fetch(&c).await {
        Ok((recs, cursor)) => {
            let n = crate::log_intake::analyse_records(state, tenant, &format!("connector-{}", c.id), &c.name, &recs);
            (c.cursor, c.last_count, c.last_error) = (cursor, n as u64, String::new());
        }
        Err(e) => {
            tracing::warn!("custom connector {}/{}: {e}", tenant, c.name);
            c.last_error = e;
        }
    }
    c
}

/// Saves a run's state without undoing an admin's edit made meanwhile.
async fn save_state(state: &AppState, tenant: &str, done: Connector) {
    let mut cs = load(state, tenant).await;
    if let Some(c) = cs.iter_mut().find(|c| c.id == done.id && c.url == done.url) {
        (c.cursor, c.last_run, c.last_count, c.last_error) = (done.cursor, done.last_run, done.last_count, done.last_error);
        let _ = store(state, tenant, &cs).await;
    }
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            let now = chrono::Utc::now().timestamp();
            for tenant in crate::predictions::tenant_ids(&state).into_iter().filter(|t| crate::log_intake::takes_logs(&state, t)) {
                for c in load(&state, &tenant).await {
                    if c.enabled && now - c.last_run >= c.every_minutes.max(1) as i64 * 60 {
                        let done = run_one(&state, &tenant, c).await;
                        save_state(&state, &tenant, done).await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

/// The connectors without their secret values.
fn public(cs: &[Connector]) -> Vec<Connector> {
    cs.iter().cloned().map(|mut c| {
        for h in c.headers.iter_mut().filter(|h| h.secret) {
            h.value.clear();
        }
        c
    }).collect()
}

/// `GET /api/siem/connectors/custom`
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    Json(json!({ "status": "ok", "connectors": public(&load(&state, &ctx.scope()).await) })).into_response()
}

/// Checks a connector from the console and keeps the stored secrets of headers sent empty.
fn prepare(mut c: Connector, old: &[Connector]) -> Result<Connector, String> {
    c.name = c.name.trim().chars().take(80).collect();
    c.url = c.url.trim().to_string();
    if c.name.is_empty() {
        return Err("Every connector needs a name".into());
    }
    if !c.url.starts_with("https://") && !c.url.starts_with("http://") {
        return Err(format!("'{}': the address must start with https://", c.name));
    }
    if !matches!(c.method.to_uppercase().as_str(), "GET" | "POST") {
        return Err(format!("'{}': the method must be GET or POST", c.name));
    }
    c.every_minutes = c.every_minutes.clamp(1, 24 * 60);
    let prev = old.iter().find(|o| !c.id.is_empty() && o.id == c.id);
    for h in c.headers.iter_mut() {
        h.name = h.name.trim().to_string();
        if h.name.is_empty() || !h.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(format!("'{}': header name '{}' is not valid", c.name, h.name));
        }
        if h.secret {
            h.value = if h.value.is_empty() {
                prev.and_then(|p| p.headers.iter().find(|o| o.name.eq_ignore_ascii_case(&h.name) && o.secret)).map(|o| o.value.clone()).unwrap_or_default()
            } else {
                provigil_common::secrets::seal(&h.value)
            };
        }
    }
    if c.id.is_empty() {
        c.id = uuid::Uuid::new_v4().to_string();
    }
    // the read position stays unless the address or the cursor changed
    match prev {
        Some(p) if p.url == c.url && p.cursor_field == c.cursor_field && p.cursor_start == c.cursor_start => {
            (c.cursor, c.last_run, c.last_count, c.last_error) = (p.cursor.clone(), p.last_run, p.last_count, p.last_error.clone());
        }
        _ => (c.cursor, c.last_run, c.last_count, c.last_error) = (String::new(), 0, 0, String::new()),
    }
    Ok(c)
}

#[derive(Deserialize)]
pub struct PutBody {
    connectors: Vec<Connector>,
}

/// `PUT /api/siem/connectors/custom` (client admin): the whole list.
pub async fn put(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(b): Json<PutBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    if b.connectors.len() > MAX_CONNECTORS {
        return err(StatusCode::BAD_REQUEST, format!("At most {MAX_CONNECTORS} connectors"));
    }
    let old = load(&state, &tenant).await;
    let mut cs = Vec::new();
    for c in b.connectors {
        match prepare(c, &old) {
            Ok(c) => cs.push(c),
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        }
    }
    match store(&state, &tenant, &cs).await {
        Ok(()) => Json(json!({ "status": "ok", "connectors": public(&cs) })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// `POST /api/siem/connectors/custom/test` `{connector}`: one read, nothing stored or analysed.
pub async fn test(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(c): Json<Connector>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let c = match prepare(c, &load(&state, &tenant).await) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    match fetch(&c).await {
        Ok((recs, cursor)) => Json(json!({ "status": "ok", "count": recs.len(), "sample": recs.iter().take(5).collect::<Vec<_>>(), "next_cursor": cursor })).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, e),
    }
}

/// `POST /api/siem/connectors/custom/:id/run` (client admin): run now.
pub async fn run_now(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let Some(c) = load(&state, &tenant).await.into_iter().find(|c| c.id == id) else {
        return err(StatusCode::NOT_FOUND, "No such connector");
    };
    let done = run_one(&state, &tenant, c).await;
    save_state(&state, &tenant, done.clone()).await;
    Json(json!({ "status": "ok", "connector": public(&[done])[0] })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_paths_and_cursors() {
        let body = r#"{"data":{"items":[{"id":9,"t":"2026-12-01T10:00:00Z"},{"id":10,"t":"2026-12-02T09:00:00Z"}]},"links":{"next":"/api?page=2"}}"#;
        let (recs, whole) = records_of(body, "data.items").unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(at(&whole, "links.next"), "/api?page=2");
        assert_eq!(at(&whole, "data.items.1.id"), 10);
        assert_eq!(next_cursor(&recs, "id", "8"), "10"); // numbers as numbers: 10 > 9
        assert_eq!(next_cursor(&recs, "t", ""), "2026-12-02T09:00:00Z");
        assert_eq!(records_of("{\"a\":1}\n{\"a\":2}\n", "").unwrap().0.len(), 2);
        assert!(records_of("<html>", "").is_err());
        let old = vec![Connector { id: "x".into(), url: "https://a/b".into(), headers: vec![Header { name: "Authorization".into(), value: "SEALED".into(), secret: true }], cursor: "5".into(), ..Default::default() }];
        let c = Connector { id: "x".into(), name: "n".into(), url: "https://a/b".into(), method: "GET".into(), headers: vec![Header { name: "Authorization".into(), value: String::new(), secret: true }], ..Default::default() };
        let p = prepare(c.clone(), &old).unwrap();
        assert_eq!((p.headers[0].value.as_str(), p.cursor.as_str()), ("SEALED", "5"));
        assert!(prepare(Connector { headers: vec![Header { name: "X\r\nY".into(), ..Default::default() }], ..c.clone() }, &old).is_err());
        assert!(prepare(Connector { url: "file:///etc/passwd".into(), ..c }, &old).is_err());
    }
}
