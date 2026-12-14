//! ITSM status back to the case (specs/itsm-sync.md): the tickets a case opened (soar.rs
//! `create_ticket`) are kept in `soar_case_tickets`; every 10 minutes each open one is read from
//! Jira / ServiceNow and a change of status is noted on the case (comment and journey). A case
//! is not closed by the ticket: an analyst closes it (the ticket may close for other reasons).
//! `GET /api/soar/cases/:id/tickets`.

use std::time::Duration;

use axum::extract::{Extension, Path, State};
use axum::Json;
use provigil_common::soar as ps;
use provigil_common::soar::SoarStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS soar_case_tickets (case_id String, kind LowCardinality(String), ticket_key String, url String, integration_id String, status String, done UInt8, created_at UInt64, checked_at UInt64, version UInt64) \
     ENGINE = ReplacingMergeTree(version) ORDER BY (case_id, ticket_key)";

#[derive(clickhouse::Row, Serialize, Deserialize, Debug, Clone)]
pub struct CaseTicket {
    pub case_id: String,
    pub kind: String,
    pub ticket_key: String,
    pub url: String,
    pub integration_id: String,
    pub status: String,
    pub done: u8,
    pub created_at: u64,
    pub checked_at: u64,
    pub version: u64,
}

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

async fn save(state: &AppState, tenant: &str, t: &CaseTicket) {
    let mut t = t.clone();
    t.version = chrono::Utc::now().timestamp_micros().max(0) as u64;
    let r = async {
        let mut ins = state.db.tenant_client(tenant).insert("soar_case_tickets").map_err(|e| e.to_string())?;
        ins.write(&t).await.map_err(|e| e.to_string())?;
        ins.end().await.map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!("ticket {} of case {} not saved: {e}", t.ticket_key, t.case_id);
    }
}

/// Called when a case opens a ticket.
pub async fn record(state: &AppState, tenant: &str, case_id: &str, kind: &str, key: &str, url: &str, integration_id: &str) {
    let t = CaseTicket { case_id: case_id.into(), kind: kind.into(), ticket_key: key.into(), url: url.into(), integration_id: integration_id.into(), status: "Open".into(), done: 0, created_at: now(), checked_at: 0, version: 0 };
    save(state, tenant, &t).await;
}

async fn tickets(state: &AppState, tenant: &str, open_only: bool, case_id: Option<&str>) -> Vec<CaseTicket> {
    let mut q = String::from("SELECT ?fields FROM soar_case_tickets FINAL WHERE 1");
    if open_only {
        q.push_str(" AND done = 0");
    }
    if case_id.is_some() {
        q.push_str(" AND case_id = ?");
    }
    let mut query = state.db.tenant_client(tenant).query(&q);
    if let Some(c) = case_id {
        query = query.bind(c);
    }
    query.fetch_all::<CaseTicket>().await.unwrap_or_default()
}

/// Reads the open tickets of a client; notes each change on its case.
pub async fn sync_tenant(state: &AppState, tenant: &str) {
    if !crate::licence::client_has(state, tenant, provigil_common::modules::SOAR) {
        return;
    }
    let st = crate::soar::store(state);
    for mut t in tickets(state, tenant, true, None).await {
        let Some(cfg) = ps::actions::find_integration(&st, tenant, &t.kind, &json!({ "integration_id": t.integration_id })).await else { continue };
        match ps::itsm::status(&t.kind, &cfg, &t.ticket_key).await {
            Ok(s) => {
                let changed = s.status != t.status;
                t.checked_at = now();
                if changed {
                    let note = format!("Ticket {} is now {}{}", t.ticket_key, s.status, if s.done { " (finished in the ticketing system)" } else { "" });
                    st.soar_add_comment(&t.case_id, "ITSM", &note, tenant).await;
                    crate::case_detail::journey(state, tenant, &t.case_id, "ITSM", "ticket", &note).await;
                    t.status = s.status;
                    t.done = s.done as u8;
                }
                save(state, tenant, &t).await;
            }
            Err(e) => tracing::debug!("ticket {} of {tenant}: {e}", t.ticket_key),
        }
    }
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            for t in crate::predictions::tenant_ids(&state) {
                sync_tenant(&state, &t).await;
            }
        }
    });
}

/// `GET /api/soar/cases/:id/tickets`
pub async fn get_case_tickets(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Json<Value> {
    Json(json!({ "status": "success", "data": tickets(&state, &ctx.scope(), false, Some(&id)).await }))
}
