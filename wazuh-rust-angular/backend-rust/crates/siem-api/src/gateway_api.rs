//! siem-api's internal API for `provigil-gateway` (`specs/provigil-gateway.md` 3.4): the rare work
//! that stays here. On `SIEM_API_INTERNAL_ADDR` (127.0.0.1:9102), each call with
//! `GATEWAY_INTERNAL_TOKEN`; the gateway has checked the agent's key and tenant already.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use provigil_agent_server::keys::ct_eq;
use serde_json::{json, Value};
use tracing::{error, info, warn};

use crate::AppState;

/// An events batch of the agent (`http.rs` of the gateway) and a little more.
const BODY_LIMIT: usize = 17 * 1024 * 1024;

fn refused(code: StatusCode, message: &str) -> Response {
    (code, Json(json!({ "status": "error", "message": message }))).into_response()
}

async fn guard(State(token): State<String>, req: Request, next: Next) -> Response {
    let sent = req.headers().get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default();
    if !ct_eq(sent.as_bytes(), token.as_bytes()) {
        return refused(StatusCode::UNAUTHORIZED, "invalid gateway token");
    }
    next.run(req).await
}

/// `POST /internal/gateway/enroll`: `{request, tenant_key, peer}` → the enrollment's answer.
async fn enroll(State(state): State<AppState>, Json(v): Json<Value>) -> Response {
    let r = &v["request"];
    let s = |k: &str| r[k].as_str().map(str::to_string).filter(|x| !x.is_empty());
    let mut headers = HeaderMap::new();
    if let Some(k) = v["tenant_key"].as_str().and_then(|k| HeaderValue::from_str(k).ok()) {
        headers.insert("x-tenant-key", k);
    }
    let payload = crate::EnrollAgentPayload { name: s("name").unwrap_or_default(), ip: None, groups: s("groups"), os_type: s("os_type"), force: r["force"].as_bool() };
    match crate::enroll_agent(&state, &headers, None, payload).await {
        Ok(a) => Json(a).into_response(),
        Err((code, msg)) => refused(code, &msg),
    }
}

/// `POST /internal/gateway/ar_log`: an agent's response program lines.
async fn ar_log(State(state): State<AppState>, Json(v): Json<Value>) -> Response {
    let (agent, name, ip) = (v["agent_id"].as_str().unwrap_or_default(), v["name"].as_str().unwrap_or_default(), v["ip"].as_str().unwrap_or_default());
    let lines: Vec<String> = v["lines"].as_array().into_iter().flatten().filter_map(|l| l.as_str().map(str::to_string)).collect();
    if agent.is_empty() {
        return refused(StatusCode::BAD_REQUEST, "agent_id is required");
    }
    crate::provigil_manager::on_agent_ar_lines(&state, agent, name, ip, lines).await;
    Json(json!({ "status": "ok" })).into_response()
}

/// `POST /internal/gateway/events`: an agent's events that are siem-api's to handle.
async fn events(State(state): State<AppState>, Json(v): Json<Value>) -> Response {
    let agent = v["agent_id"].as_str().unwrap_or_default().to_string();
    // the gateway proved the key: the agent's own key lets the usual tenant checks pass
    let key = state.auth_keystore.read().unwrap().find_by_id(&agent).map(|k| k.raw_key.clone());
    let Some(key) = key.and_then(|k| HeaderValue::from_str(&format!("Bearer {k}")).ok()) else {
        return refused(StatusCode::NOT_FOUND, "agent not enrolled here");
    };
    // a Windows collector's forwarding state per computer: for the Collectors page, not a log
    let (status, events): (Vec<Value>, Vec<Value>) = v["events"].as_array().cloned().unwrap_or_default().into_iter().partition(|e| e["event_type"] == "wef_status");
    if let Some(last) = status.last() {
        crate::collectors::record_wef_status(&agent, last);
    }
    if events.is_empty() {
        return Json(json!({ "status": "ok" })).into_response();
    }
    let mut headers = HeaderMap::new();
    headers.insert("authorization", key);
    match crate::ingest_batch(&state, &headers, json!({ "agent_id": agent, "events": events })).await {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(code) => refused(code, "events refused"),
    }
}

/// `POST /internal/gateway/forwarded`: `{agent_id, tenant_id, name, events}`, what a collector
/// agent gathered from other computers (the gateway proved the key and the SIEM licence).
async fn forwarded(State(state): State<AppState>, Json(v): Json<Value>) -> Response {
    let s = |k: &str| v[k].as_str().unwrap_or_default();
    let agent = s("agent_id").to_string();
    if agent.is_empty() || s("tenant_id").is_empty() {
        return refused(StatusCode::BAD_REQUEST, "agent_id and tenant_id needed");
    }
    // answered once handed to the rule engine and stored: a refusal keeps the batch on the collector
    match take_forwarded(state, v).await {
        Ok(n) => Json(json!({ "status": "ok", "accepted": n })).into_response(),
        Err(e) => {
            tracing::warn!(collector = agent, error = %e, "Collector batch not taken; the collector keeps it");
            refused(StatusCode::SERVICE_UNAVAILABLE, &e)
        }
    }
}

/// Hands a collector's batch over to the end even when the gateway stops waiting: a request cut off
/// half way left events marked as delivered that never were, and the collector's second try was then
/// taken for duplicates. One batch of a collector at a time, so a second try sees how the first ended.
async fn take_forwarded(state: AppState, v: Value) -> Result<usize, String> {
    static TURNS: std::sync::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>> = std::sync::Mutex::new(BTreeMap::new());
    let turn = TURNS.lock().unwrap().entry(v["agent_id"].as_str().unwrap_or_default().to_string()).or_default().clone();
    let work = tokio::spawn(async move {
        let _turn = turn.lock().await;
        let s = |k: &str| v[k].as_str().unwrap_or_default();
        let events = v["events"].as_array().map(Vec::as_slice).unwrap_or_default();
        crate::log_intake::analyse_forwarded(&state, s("tenant_id"), s("agent_id"), s("name"), events).await
    });
    work.await.unwrap_or_else(|e| Err(e.to_string()))
}

/// `POST /internal/gateway/deploy_report`: `{token, from, rows}`, a mass deployment's results.
async fn deploy_report(State(state): State<AppState>, Json(v): Json<Value>) -> Response {
    match crate::deploy_tokens::report(&state, &v).await {
        Ok(n) => Json(json!({ "status": "ok", "stored": n })).into_response(),
        Err((code, msg)) => refused(code, &msg),
    }
}

/// An agent's version as the console compares it, `ProVigil v<version>` (provigil-db and the
/// inventory write it so): a ProVigil agent's keepalive has the bare number.
fn shown_version(v: &str) -> Option<String> {
    let v = v.trim();
    let bare = v.starts_with(|c: char| c.is_ascii_digit()) && !v.starts_with("4.");
    (!v.is_empty()).then(|| if bare { format!("ProVigil v{v}") } else { v.to_string() })
}

/// `POST /internal/gateway/keepalives`: batched agent keepalive updates from `provigil-gateway`.
async fn keepalives(State(state): State<AppState>, Json(v): Json<Value>) -> Response {
    let Some(items) = v["items"].as_array() else {
        return refused(StatusCode::BAD_REQUEST, "items array is required");
    };
    let now = chrono::Utc::now();
    let mut updated = 0usize;
    let mut to_save: Vec<(String, siem_core::Agent)> = Vec::new();
    // agents that just came online (new, restarted, reconnected): tamper protection locks them again
    let mut came_online: Vec<(String, String)> = Vec::new();
    for item in items {
        let Some(agent_id) = item["agent_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if state.deleted_agents.read().unwrap().contains(agent_id)
            || crate::is_deactivated(&state, agent_id)
        {
            continue;
        }
        let enrolled_opt = state.enrolled.read().unwrap().get(agent_id).cloned();
        let tenant = crate::tenancy::tenant_of(&state.agent_tenants.read().unwrap(), agent_id);
        let ip = item["ip"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let version = item["version"].as_str().and_then(shown_version);

        let ag_clone = {
            let mut agents = state.agents.write().unwrap();
            if agents.get(agent_id).is_none_or(|a| a.status != siem_core::AgentStatus::Active) {
                came_online.push((tenant.clone(), agent_id.to_string()));
            }
            let ag = agents.entry(agent_id.to_string()).or_insert_with(|| {
                let (name, os_type) = enrolled_opt
                    .as_ref()
                    .map(|e| {
                        (
                            e.name.clone(),
                            if e.os_type.is_empty() { "linux".to_string() } else { e.os_type.clone() },
                        )
                    })
                    .unwrap_or_else(|| (agent_id.to_string(), "linux".to_string()));
                siem_core::Agent {
                    id: agent_id.to_string(),
                    name,
                    ip: ip.unwrap_or("any").to_string(),
                    os: if os_type.eq_ignore_ascii_case("windows") { "Windows".into() } else { "Linux".into() },
                    version: version.clone().unwrap_or_else(|| "1.0.0".into()),
                    status: siem_core::AgentStatus::Active,
                    last_keepalive: now,
                    os_type,
                }
            });
            ag.last_keepalive = now;
            ag.status = siem_core::AgentStatus::Active;
            if let Some(ip_val) = ip {
                if ip_val != "any" {
                    ag.ip = ip_val.to_string();
                }
            }
            if let Some(v) = version {
                ag.version = v;
            }
            ag.clone()
        };
        to_save.push((tenant, ag_clone));
        updated += 1;
    }
    for (tenant, ag) in to_save {
        state.db.save_agent_row(&tenant, &ag);
    }
    if !came_online.is_empty() {
        let st = state.clone();
        tokio::spawn(async move { crate::tamper::apply(&st, came_online, Vec::new()).await });
    }
    Json(json!({ "status": "ok", "updated": updated })).into_response()
}

pub fn app(state: AppState, token: String) -> Router {
    Router::new()
        .route("/internal/gateway/enroll", post(enroll))
        .route("/internal/gateway/ar_log", post(ar_log))
        .route("/internal/gateway/events", post(events))
        .route("/internal/gateway/forwarded", post(forwarded))
        .route("/internal/gateway/deploy_report", post(deploy_report))
        .route("/internal/gateway/keepalives", post(keepalives))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(from_fn_with_state(token, guard))
        .with_state(state)
}

/// Starts the listener; without a token there is none (the gateway then answers 503 for this work).
pub fn serve(state: AppState) {
    let Some(token) = std::env::var("GATEWAY_INTERNAL_TOKEN").ok().filter(|t| !t.trim().is_empty()) else {
        return warn!("GATEWAY_INTERNAL_TOKEN is not set: agent enrollment through the gateway is off");
    };
    let addr = std::env::var("SIEM_API_INTERNAL_ADDR").unwrap_or_else(|_| "127.0.0.1:9102".into());
    let Ok(addr) = addr.parse::<SocketAddr>() else {
        return error!("SIEM_API_INTERNAL_ADDR is not an address: {addr}");
    };
    tokio::spawn(async move {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => {
                info!("Gateway internal API on http://{addr}");
                if let Err(e) = axum::serve(l, app(state, token.trim().to_string())).await {
                    error!("Gateway internal API stopped: {e}");
                }
            }
            Err(e) => error!("Gateway internal API not started on {addr}: {e}"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_version_as_the_console_compares_it() {
        assert_eq!(shown_version("0.1.0").as_deref(), Some("ProVigil v0.1.0"));
        assert_eq!(shown_version(" ProVigil v0.2.0 ").as_deref(), Some("ProVigil v0.2.0"));
        assert_eq!(shown_version("v4.14.7").as_deref(), Some("v4.14.7"));
        assert_eq!(shown_version(" "), None);
    }

    async fn call(app: &Router, path: &str, token: &str, body: Value) -> (u16, Value) {
        use tower::ServiceExt;
        let req = axum::http::Request::post(path).header("authorization", format!("Bearer {token}")).header("content-type", "application/json").body(axum::body::Body::from(body.to_string())).unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        let code = r.status().as_u16();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        (code, serde_json::from_slice(&b).unwrap_or_default())
    }

    #[tokio::test]
    async fn token_enroll_and_events() {
        let state = crate::test_state::state().await;
        state.agent_keys.set_for_test("acme", "tk-acme");
        let app = app(state.clone(), "secret".into());
        assert_eq!(call(&app, "/internal/gateway/enroll", "wrong", json!({})).await.0, 401);
        // no new computer before the client accepted the agreement
        let pc = json!({ "request": { "name": "gw-pc", "os_type": "windows" }, "tenant_key": "tk-acme", "peer": "10.0.0.1" });
        let (code, a) = call(&app, "/internal/gateway/enroll", "secret", pc.clone()).await;
        assert_eq!(code, 403, "{a}");
        assert!(a.to_string().contains("agreement") && state.enrolled.read().unwrap().is_empty(), "{a}");
        crate::agreement::accept_for_test("acme");
        let (code, a) = call(&app, "/internal/gateway/enroll", "secret", pc).await;
        assert_eq!((code, a["tenant_id"].as_str()), (200, Some("acme")), "{a}");
        assert!(a["raw_key"].as_str().is_some_and(|k| !k.is_empty()));
        let (code, _) = call(&app, "/internal/gateway/enroll", "secret", json!({ "request": { "name": "x" }, "tenant_key": "nope" })).await;
        assert_eq!(code, 401, "an unknown tenant key");
        let id = a["agent_id"].as_str().unwrap();
        let ev = json!({ "agent": { "id": id, "name": "gw-pc" }, "event_type": "agent_status", "message": "hello" });
        assert_eq!(call(&app, "/internal/gateway/events", "secret", json!({ "agent_id": id, "events": [ev] })).await.0, 200);
        assert_eq!(call(&app, "/internal/gateway/events", "secret", json!({ "agent_id": "99999", "events": [] })).await.0, 404);
        assert_eq!(call(&app, "/internal/gateway/ar_log", "secret", json!({ "agent_id": id, "lines": [] })).await.0, 200);
        if let Some(ag) = state.agents.write().unwrap().get_mut(id) {
            ag.status = siem_core::AgentStatus::Disconnected;
        }
        let (code, kresp) = call(&app, "/internal/gateway/keepalives", "secret", json!({ "items": [{ "agent_id": id, "ip": "10.0.0.5", "version": "1.0.0" }] })).await;
        assert_eq!((code, kresp["updated"].as_u64()), (200, Some(1)));
        assert_eq!(state.agents.read().unwrap().get(id).map(|a| a.status.clone()), Some(siem_core::AgentStatus::Active));
    }

    #[tokio::test]
    async fn a_collector_batch_cut_off_by_the_gateway_is_still_handed_over_once() {
        let state = crate::test_state::state().await;
        let ev = |n: u32| json!({ "event_type": "forwarded_windows", "message": json!({ "Event": format!("<Event><System><EventID>12</EventID><EventRecordID>{n}</EventRecordID><Channel>Sysmon</Channel><Computer>PC-CUT</Computer></System></Event>") }).to_string() });
        let batch = json!({ "agent_id": "043", "tenant_id": "acme", "name": "wec02", "events": (0..50).map(ev).collect::<Vec<_>>() });
        // the gateway gives up at once; the collector sends the same batch again
        let mut first = Box::pin(take_forwarded(state.clone(), batch.clone()));
        assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(std::future::Future::poll(first.as_mut(), cx).is_pending())).await);
        drop(first);
        assert_eq!(take_forwarded(state, batch).await, Ok(0), "all of it had been handed over");
        let sent = crate::log_intake::ENGINE_SENT.lock().unwrap().iter().filter(|d| String::from_utf8_lossy(d).contains("PC-CUT")).count();
        assert_eq!(sent, 50);
    }

    #[tokio::test]
    async fn syslog_lines_sent_again_are_stored_once() {
        let state = crate::test_state::state().await;
        let ev = |n: u32| json!({ "event_type": "forwarded_syslog", "timestamp": format!("2026-12-14T06:55:48.{n:09}Z"), "peer": "10.1.2.3", "message": "<34>Dec 14 10:00:00 web1 app: the same text" });
        let batch = |r: std::ops::Range<u32>| json!({ "agent_id": "044", "tenant_id": "acme", "name": "col01", "events": r.map(ev).collect::<Vec<_>>() });
        assert_eq!(take_forwarded(state.clone(), batch(0..10)).await, Ok(10), "equal texts at other times are all kept");
        assert_eq!(take_forwarded(state.clone(), batch(0..10)).await, Ok(0), "its answer was lost");
        // cut differently the second time: the rest of the repeats, then new lines
        assert_eq!(take_forwarded(state.clone(), batch(10..20)).await, Ok(10));
        assert_eq!(take_forwarded(state.clone(), batch(15..25)).await, Ok(5));
        assert_eq!(take_forwarded(state.clone(), batch(12..15)).await, Ok(0));
        assert_eq!(take_forwarded(state, batch(25..30)).await, Ok(5));
    }

    #[tokio::test]
    async fn collector_events() {
        let state = crate::test_state::state().await;
        let app = app(state.clone(), "secret".into());
        let xml = "<Event><System><EventID>4625</EventID><Channel>Security</Channel><Computer>PC-17.corp.local</Computer></System><EventData><Data Name='TargetUserName'>bob</Data></EventData></Event>";
        let win = json!({ "event_type": "forwarded_windows", "message": json!({ "Message": "An account failed to log on.", "Event": xml }).to_string() });
        let sys = json!({ "event_type": "forwarded_syslog", "peer": "10.1.2.3", "message": "<34>Dec 10 10:00:00 web1 sshd[9]: Failed password for root" });
        let odd = json!({ "event_type": "forwarded_syslog", "peer": "not an address", "message": "<34>x" });
        let (code, r) = call(&app, "/internal/gateway/forwarded", "secret", json!({ "agent_id": "042", "tenant_id": "acme", "name": "wec01", "events": [win.clone(), sys, odd] })).await;
        assert_eq!((code, r["accepted"].as_u64()), (200, Some(3)), "{r}");
        // the Windows event went to the rule engine as the computer's, like an agent's own event
        let sent: Vec<String> = crate::log_intake::ENGINE_SENT.lock().unwrap().iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect();
        assert!(sent.iter().any(|d| d.contains("[042] (PC-17.corp.local)") && d.contains("TargetUserName")), "{sent:?}");
        // the engine's output comes back under the computer's entry
        let mut out = json!({ "agent": { "id": "042", "name": "PC-17.corp.local" } });
        crate::log_intake::to_collected(&mut out);
        assert_eq!(out["agent"]["id"], "fwd-042-pc-17.corp.local");
        let mut own = json!({ "agent": { "id": "042", "name": "wec01" } });
        crate::log_intake::to_collected(&mut own);
        assert_eq!(own["agent"]["id"], "042", "the collector's own events stay its own");
        // each computer its own entry; the line without a hostname under the collector's source
        let name = |id: &str| state.agents.read().unwrap().get(id).map(|a| a.name.clone());
        assert_eq!(name("fwd-042-pc-17.corp.local").as_deref(), Some("PC-17.corp.local"));
        assert_eq!(state.agent_tenants.read().unwrap().get("fwd-042-pc-17.corp.local").map(String::as_str), Some("acme"));
        assert_eq!(name("fwd-042-web1").as_deref(), Some("web1"));
        assert_eq!(name("ingest-042").as_deref(), Some("wec01 (collector)"));
        assert_eq!(call(&app, "/internal/gateway/forwarded", "secret", json!({ "agent_id": "042", "events": [] })).await.0, 400, "no tenant");
        assert_eq!(call(&app, "/internal/gateway/forwarded", "wrong", json!({})).await.0, 401);
    }
}
