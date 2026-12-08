//! Retention phase R4 (specs/provigil-retention.md): a retention policy per client database.
//!
//! A policy overrides the global hot days of events and alerts (`SIEM_EVENTS_RETENTION_DAYS`,
//! `SIEM_ALERTS_RETENTION_DAYS`) and the archive period (archive settings). An empty value keeps
//! the global one. Used by db.rs `apply_retention`, the archive pass and the day-partition move.

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use tracing::{info, warn};

use crate::tenancy::AuthCtx;
use crate::AppState;

const DDL: &str = "CREATE TABLE IF NOT EXISTS retention_policies (tenant_db String, events_days Nullable(UInt32), alerts_days Nullable(UInt32), archive_days Nullable(UInt32), updated_by String, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY tenant_db";

pub async fn load(state: &AppState) {
    if let Err(e) = state.db.main().query(&provigil_common::ddl::on_cluster(DDL)).execute().await {
        warn!("retention_policies table: {e}");
    }
}

/// A client's own values; None keeps the global value.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct Policy {
    pub events_days: Option<u32>,
    pub alerts_days: Option<u32>,
    pub archive_days: Option<u32>,
}

/// Every client's policy, by database.
pub async fn policies(root: &clickhouse::Client) -> HashMap<String, Policy> {
    let q = format!("SELECT tenant_db, events_days, alerts_days, archive_days FROM `{}`.retention_policies FINAL", crate::tenancy::DEFAULT_DB);
    root.query(&q)
        .fetch_all::<PRow>()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.tenant_db, Policy { events_days: r.events_days, alerts_days: r.alerts_days, archive_days: r.archive_days }))
        .collect()
}

#[derive(clickhouse::Row, Deserialize)]
struct PRow {
    tenant_db: String,
    events_days: Option<u32>,
    alerts_days: Option<u32>,
    archive_days: Option<u32>,
}

/// Hot days of events and alerts (0: kept for ever) and archive days of `db`.
pub fn days(map: &HashMap<String, Policy>, db: &str, archive_default: u32) -> (u32, u32, u32) {
    let p = map.get(db).copied().unwrap_or_default();
    let (events, alerts) = crate::db::retention_days();
    (p.events_days.unwrap_or(events), p.alerts_days.unwrap_or(alerts), p.archive_days.unwrap_or(archive_default))
}

fn check(p: &Policy) -> Result<(), &'static str> {
    if p.events_days.is_some_and(|d| d > 3650) || p.alerts_days.is_some_and(|d| d > 3650) {
        return Err("hot days must be 0-3650 (0 keeps for ever)");
    }
    if p.archive_days.is_some_and(|d| !(1..=3650).contains(&d)) {
        return Err("archive days must be 1-3650");
    }
    Ok(())
}

fn refuse() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": "Only the super admin changes retention" }))).into_response()
}

async fn view(state: &AppState, only: Option<String>) -> Response {
    let map = policies(state.db.root()).await;
    let archive = crate::archive::settings_summary(state.db.root()).await;
    let dbs: Vec<String> = match only {
        Some(db) => vec![db],
        None => {
            state
                .db
                .root()
                .query("SELECT name FROM system.databases WHERE name = ? OR startsWith(name, 'ndr_') ORDER BY name")
                .bind(crate::tenancy::DEFAULT_DB)
                .fetch_all()
                .await
                .unwrap_or_default()
        }
    };
    let (events, alerts) = crate::db::retention_days();
    let clients: Vec<_> = dbs
        .iter()
        .map(|db| {
            let (e, a, r) = days(&map, db, archive.1);
            json!({ "db": db, "policy": map.get(db).copied().unwrap_or_default(), "events_days": e, "alerts_days": a, "archive_days": r })
        })
        .collect();
    Json(json!({ "defaults": { "events_days": events, "alerts_days": alerts, "archive_days": archive.1, "archive_enabled": archive.0 }, "clients": clients })).into_response()
}

/// `GET /api/admin/retention`: the defaults and every client's policy (super admin).
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    if !ctx.is_super() {
        return refuse();
    }
    view(&state, None).await
}

/// `GET /api/siem/retention`: the caller's own client (read only).
pub async fn mine(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    view(&state, Some(crate::tenancy::tenant_db_name(&ctx.scope()))).await
}

/// `PUT /api/admin/retention/{db}` `{events_days?, alerts_days?, archive_days?}` (null: the default)
pub async fn put(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(db): Path<String>, Json(p): Json<Policy>) -> Response {
    if !ctx.is_super() {
        return refuse();
    }
    if !(db == crate::tenancy::DEFAULT_DB || db.starts_with("ndr_")) || !db.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "unknown client database" }))).into_response();
    }
    if let Err(e) = check(&p) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let res = state
        .db
        .main()
        .query("INSERT INTO retention_policies (tenant_db, events_days, alerts_days, archive_days, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&db)
        .bind(p.events_days)
        .bind(p.alerts_days)
        .bind(p.archive_days)
        .bind(&ctx.username)
        .bind(chrono::Utc::now().timestamp_millis() as u64)
        .execute()
        .await;
    if let Err(e) = res {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e.to_string() }))).into_response();
    }
    info!("retention of {db} set by {}: {p:?}", ctx.username);
    let st = state.clone();
    tokio::spawn(async move { crate::db::apply_retention(st.db.root()).await });
    Json(json!({ "status": "ok" })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_overrides_only_what_it_sets() {
        let (events, alerts) = crate::db::retention_days();
        let mut m = HashMap::new();
        m.insert("ndr_acme".to_string(), Policy { events_days: Some(30), alerts_days: None, archive_days: Some(2555) });
        assert_eq!(days(&m, "ndr_acme", 365), (30, alerts, 2555));
        assert_eq!(days(&m, "ndr_other", 365), (events, alerts, 365));
        assert!(check(&Policy { archive_days: Some(0), ..Default::default() }).is_err());
        assert!(check(&Policy { events_days: Some(0), ..Default::default() }).is_ok());
    }
}
