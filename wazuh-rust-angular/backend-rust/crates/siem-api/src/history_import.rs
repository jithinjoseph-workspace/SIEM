//! History import from another SIEM (specs/history-import.md): a tenant admin points at Splunk,
//! Elasticsearch / OpenSearch or QRadar with a query and up to 90 days; a background job pages
//! through the results and sends the Windows events among them (event XML, Winlogbeat / NXLog
//! JSON) through the same analysis as live ones, with their own times, so the user baselines
//! (logon history, peer behaviour) start with months of history instead of none. Every other record
//! is stored as an event with its own time (searchable, and read by retro hunts and reports), but
//! not run through the live rules, which would raise today's alerts for months-old lines.
//! Records without a time are counted and skipped.
//! Credentials are used for the job only and never stored.
//!
//! `POST /api/v1/siem/history-import` (tenant admin), `GET /api/v1/siem/history-import`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::{self, AuthCtx};
use crate::AppState;

const BATCH: usize = 2000;
const MAX_DAYS: u32 = 90;

#[derive(Deserialize, Clone)]
pub struct Req {
    /// splunk | elastic | qradar
    kind: String,
    /// Splunk management address (https://host:8089), Elasticsearch address, QRadar console
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    /// Splunk / Elastic token, Elastic "id:key" API key, QRadar SEC token
    #[serde(default)]
    token: String,
    /// Splunk search (default `index=wineventlog`), Elastic index pattern (default `winlogbeat-*`),
    /// QRadar AQL condition (default `LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'`)
    #[serde(default)]
    query: String,
    #[serde(default = "days")]
    days: u32,
    #[serde(default)]
    tls_insecure: bool,
}

fn days() -> u32 {
    30
}

#[derive(Serialize, Clone, Default)]
pub struct Job {
    id: String,
    kind: String,
    url: String,
    days: u32,
    started: i64,
    finished: i64,
    state: String,
    read: u64,
    analysed: u64,
    /// other records stored with their own time
    #[serde(default)]
    stored: u64,
    skipped: u64,
    error: String,
}

fn jobs() -> &'static Mutex<HashMap<String, Vec<Job>>> {
    static J: OnceLock<Mutex<HashMap<String, Vec<Job>>>> = OnceLock::new();
    J.get_or_init(Default::default)
}

fn update(tenant: &str, id: &str, f: impl FnOnce(&mut Job)) {
    if let Some(j) = jobs().lock().unwrap().get_mut(tenant).and_then(|l| l.iter_mut().find(|j| j.id == id)) {
        f(j);
    }
}

fn client(insecure: bool) -> Result<reqwest::Client, String> {
    reqwest::Client::builder().timeout(Duration::from_secs(300)).danger_accept_invalid_certs(insecure).build().map_err(|e| e.to_string())
}

/// What one page gave: event XML, JSON documents, and how many records it had.
#[derive(Default)]
pub struct Page {
    xml: Vec<String>,
    docs: Vec<Value>,
    /// non-Windows records: (time in ms, the record)
    other: Vec<(u64, String)>,
    records: usize,
}

/// A record's time in ms: epoch seconds or ms, or a date-time text (RFC 3339 or `YYYY-MM-DD HH:MM:SS`).
pub(crate) fn when(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok())) {
        return Some(if n > 1e11 { n as u64 } else { (n * 1000.0) as u64 }).filter(|t| *t > 0);
    }
    let s = v.as_str()?.trim();
    chrono::DateTime::parse_from_rfc3339(s).map(|d| d.timestamp_millis() as u64).ok()
        .or_else(|| chrono::NaiveDateTime::parse_from_str(s.get(..19)?, "%Y-%m-%d %H:%M:%S").ok().map(|d| d.and_utc().timestamp_millis() as u64))
        .or_else(|| chrono::DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z").ok().map(|d| d.timestamp_millis() as u64))
}

impl Page {
    /// Sorts one JSON record: a Windows event, or another record with its time.
    fn json(&mut self, d: Value, t: Option<u64>) {
        if crate::log_intake::is_windows_doc(&d) {
            self.docs.push(d);
        } else if let Some(t) = t.or_else(|| when(&d["@timestamp"])) {
            self.other.push((t, d.to_string()));
        }
    }
}

/// Splunk's export stream (one JSON object per line, `result._raw`).
pub fn splunk_lines(body: &str) -> Page {
    let mut p = Page::default();
    for l in body.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
        let Some(r) = v.get("result") else { continue };
        p.records += 1;
        let raw = r["_raw"].as_str().unwrap_or("");
        let t = when(&r["_time"]);
        if raw.trim_start().starts_with("<Event") {
            p.xml.push(raw.to_string());
        } else if let Some(d) = raw.trim_start().starts_with('{').then(|| serde_json::from_str::<Value>(raw).ok()).flatten() {
            p.json(d, t);
        } else if let (Some(t), false) = (t, raw.trim().is_empty()) {
            p.other.push((t, raw.to_string()));
        }
    }
    p
}

/// QRadar payloads: XML events (WinCollect XML) or JSON.
pub fn qradar_payloads(v: &Value) -> Page {
    let rows = v["events"].as_array().cloned().unwrap_or_default();
    let mut page = Page { records: rows.len(), ..Default::default() };
    for r in &rows {
        let p = r["payload"].as_str().unwrap_or("").trim().to_string();
        let t = when(&r["starttime"]);
        if p.starts_with("<Event") {
            page.xml.push(p);
        } else if let Some(d) = p.starts_with('{').then(|| serde_json::from_str::<Value>(&p).ok()).flatten() {
            page.json(d, t);
        } else if let (Some(t), false) = (t, p.is_empty()) {
            page.other.push((t, p));
        }
    }
    page
}

async fn send(state: &AppState, tenant: &str, id: &str, kind: &str, p: Page) {
    let (n, other) = crate::log_intake::analyse_history(state, tenant, &format!("history-{kind}"), &format!("History import ({kind})"), &p.xml, &p.docs).await;
    let stored = store_other(state, tenant, kind, &p.other).await;
    let skipped = (p.records.saturating_sub(n + stored)).max(other.saturating_sub(stored)) as u64;
    update(tenant, id, |j| {
        j.read += p.records as u64;
        j.analysed += n as u64;
        j.stored += stored as u64;
        j.skipped += skipped;
    });
}

/// Non-Windows records as events with their own time (not through the live rules).
async fn store_other(state: &AppState, tenant: &str, kind: &str, other: &[(u64, String)]) -> usize {
    let events: Vec<siem_core::RawEvent> = other.iter().filter_map(|(t, line)| {
        let ts = chrono::DateTime::from_timestamp_millis(*t as i64)?;
        let mut e = siem_core::RawEvent::new("000", siem_core::EventSource::Custom(format!("history-{kind}")), format!("history-import:{kind}"), line.clone());
        e.timestamp = ts;
        e.metadata.insert("tenant_id".into(), tenant.to_string());
        e.metadata.insert("imported".into(), format!("history-{kind}"));
        Some(e)
    }).collect();
    if events.is_empty() {
        return 0;
    }
    if state.db.insert_events(&events).await.is_empty() { events.len() } else { 0 }
}

async fn run_splunk(state: &AppState, tenant: &str, id: &str, r: &Req) -> Result<(), String> {
    let q = if r.query.trim().is_empty() { "index=wineventlog".to_string() } else { r.query.trim().to_string() };
    let search = if q.starts_with("search ") || q.starts_with('|') { q } else { format!("search {q}") };
    let url = format!("{}/services/search/jobs/export", r.url.trim_end_matches('/'));
    let mut req = client(r.tls_insecure)?.post(&url).form(&[("search", search.as_str()), ("earliest_time", &format!("-{}d", r.days)), ("latest_time", "now"), ("output_mode", "json")]);
    req = if r.token.is_empty() { req.basic_auth(&r.username, Some(&r.password)) } else { req.bearer_auth(&r.token) };
    let mut resp = req.send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?;
    // streamed: lines are sent in batches as they arrive
    let mut buf = String::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        buf.push_str(&String::from_utf8_lossy(&chunk));
        if buf.len() > 4 << 20 {
            let cut = buf.rfind('\n').unwrap_or(0);
            let rest = buf.split_off(cut);
            send(state, tenant, id, "splunk", splunk_lines(&buf)).await;
            buf = rest;
        }
    }
    send(state, tenant, id, "splunk", splunk_lines(&buf)).await;
    Ok(())
}

async fn run_elastic(state: &AppState, tenant: &str, id: &str, r: &Req) -> Result<(), String> {
    let http = client(r.tls_insecure)?;
    let base = r.url.trim_end_matches('/').to_string();
    let index = if r.query.trim().is_empty() { "winlogbeat-*".to_string() } else { r.query.trim().to_string() };
    let auth = |b: reqwest::RequestBuilder| {
        if !r.token.is_empty() {
            use base64::Engine;
            let key = if r.token.contains(':') { base64::engine::general_purpose::STANDARD.encode(&r.token) } else { r.token.clone() };
            b.header("Authorization", format!("ApiKey {key}"))
        } else if !r.username.is_empty() {
            b.basic_auth(&r.username, Some(&r.password))
        } else {
            b
        }
    };
    let pit: Value = auth(http.post(format!("{base}/{index}/_pit?keep_alive=5m"))).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    let mut pit_id = pit["id"].as_str().ok_or("Elasticsearch gave no point in time (version 7.10 or newer is needed)")?.to_string();
    let mut after: Option<Value> = None;
    loop {
        let mut body = json!({
            "size": BATCH, "pit": { "id": pit_id, "keep_alive": "5m" },
            "sort": [{ "@timestamp": "asc" }, { "_shard_doc": "asc" }],
            "query": { "range": { "@timestamp": { "gte": format!("now-{}d", r.days) } } },
        });
        if let Some(a) = &after {
            body["search_after"] = a.clone();
        }
        let v: Value = auth(http.post(format!("{base}/_search"))).json(&body).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        let hits = v["hits"]["hits"].as_array().cloned().unwrap_or_default();
        if hits.is_empty() {
            break;
        }
        if let Some(p) = v["pit_id"].as_str() {
            pit_id = p.to_string();
        }
        after = hits.last().map(|h| h["sort"].clone());
        let mut page = Page { records: hits.len(), ..Default::default() };
        for h in &hits {
            page.json(h["_source"].clone(), None);
        }
        send(state, tenant, id, "elastic", page).await;
    }
    let _ = auth(http.delete(format!("{base}/_pit"))).json(&json!({ "id": pit_id })).send().await;
    Ok(())
}

async fn run_qradar(state: &AppState, tenant: &str, id: &str, r: &Req) -> Result<(), String> {
    let http = client(r.tls_insecure)?;
    let base = r.url.trim_end_matches('/').to_string();
    let cond = if r.query.trim().is_empty() { "LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'".to_string() } else { r.query.trim().to_string() };
    let aql = format!("SELECT UTF8(payload) AS payload, starttime FROM events WHERE {cond} ORDER BY starttime LAST {} DAYS", r.days);
    let h = |b: reqwest::RequestBuilder| b.header("SEC", &r.token).header("Version", "12.0").header("Accept", "application/json");
    let s: Value = h(http.post(format!("{base}/api/ariel/searches"))).query(&[("query_expression", &aql)]).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    let sid = s["search_id"].as_str().ok_or("QRadar gave no search id")?.to_string();
    let total = loop {
        let st: Value = h(http.get(format!("{base}/api/ariel/searches/{sid}"))).send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        match st["status"].as_str().unwrap_or("") {
            "COMPLETED" => break st["record_count"].as_u64().unwrap_or(0),
            "ERROR" | "CANCELED" => return Err(format!("QRadar search ended: {}", st["error_messages"])),
            _ => tokio::time::sleep(Duration::from_secs(5)).await,
        }
    };
    let mut from = 0u64;
    while from < total {
        let to = (from + BATCH as u64 - 1).min(total - 1);
        let v: Value = h(http.get(format!("{base}/api/ariel/searches/{sid}/results"))).header("Range", format!("items={from}-{to}")).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        send(state, tenant, id, "qradar", qradar_payloads(&v)).await;
        from = to + 1;
    }
    Ok(())
}

/// `POST /api/v1/siem/history-import`: starts a job.
pub async fn post_import(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(r): axum::extract::Json<Req>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let bad = |m: &str| (StatusCode::BAD_REQUEST, Json(json!({ "status": "error", "message": m }))).into_response();
    if !matches!(r.kind.as_str(), "splunk" | "elastic" | "qradar") {
        return bad("kind must be splunk, elastic or qradar");
    }
    if !r.url.starts_with("https://") && !r.url.starts_with("http://") {
        return bad("The address must start with https://");
    }
    if r.days == 0 || r.days > MAX_DAYS {
        return bad("Between 1 and 90 days");
    }
    if r.kind == "qradar" && r.token.is_empty() {
        return bad("QRadar needs an authorised service token");
    }
    if jobs().lock().unwrap().get(&tenant).is_some_and(|l| l.iter().any(|j| j.state == "running")) {
        return (StatusCode::CONFLICT, Json(json!({ "status": "error", "message": "An import is already running" }))).into_response();
    }
    let job = Job { id: uuid::Uuid::new_v4().to_string(), kind: r.kind.clone(), url: r.url.clone(), days: r.days, started: chrono::Utc::now().timestamp(), state: "running".into(), ..Default::default() };
    jobs().lock().unwrap().entry(tenant.clone()).or_default().insert(0, job.clone());
    let id = job.id.clone();
    tokio::spawn(async move {
        let res = match r.kind.as_str() {
            "splunk" => run_splunk(&state, &tenant, &id, &r).await,
            "elastic" => run_elastic(&state, &tenant, &id, &r).await,
            _ => run_qradar(&state, &tenant, &id, &r).await,
        };
        update(&tenant, &id, |j| {
            j.finished = chrono::Utc::now().timestamp();
            match res {
                Ok(()) => j.state = "done".into(),
                Err(e) => {
                    j.state = "failed".into();
                    j.error = e;
                }
            }
        });
    });
    Json(json!({ "status": "ok", "job": job })).into_response()
}

/// `GET /api/v1/siem/history-import`: this client's jobs since siem-api started.
pub async fn get_jobs(Extension(ctx): Extension<AuthCtx>) -> Json<Value> {
    Json(json!({ "status": "ok", "jobs": jobs().lock().unwrap().get(&ctx.scope()).cloned().unwrap_or_default() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splunk_and_qradar_pages() {
        let body = concat!(
            r#"{"preview":false,"result":{"_raw":"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID></System></Event>","_time":"2026-01-01"}}"#, "\n",
            r#"{"preview":false,"result":{"_raw":"Jan 1 host sshd: accepted"}}"#, "\n",
            r#"{"preview":false,"result":{"_raw":"{\"winlog\":{\"event_id\":4625}}"}}"#, "\n",
            r#"{"lastrow":true}"#, "\n");
        let p = splunk_lines(body);
        assert_eq!((p.xml.len(), p.docs.len(), p.other.len(), p.records), (1, 1, 0, 3), "the syslog line has no _time");
        let q = json!({ "events": [{ "payload": "<Event><System><EventID>4624</EventID></System></Event>" }, { "payload": "AgentDevice=WindowsLog\tEventID=4624", "starttime": 1767225600000u64 }] });
        let p = qradar_payloads(&q);
        assert_eq!((p.xml.len(), p.docs.len(), p.other, p.records), (1, 0, vec![(1767225600000, "AgentDevice=WindowsLog\tEventID=4624".to_string())], 2));
        let mut e = Page::default();
        e.json(json!({ "@timestamp": "2026-01-01T00:00:00Z", "message": "fw deny" }), None);
        assert_eq!(e.other[0].0, 1767225600000);
        assert_eq!(when(&json!("2026-01-01 00:00:00.000")), Some(1767225600000));
        assert_eq!(when(&json!(1767225600)), Some(1767225600000));
    }
}
