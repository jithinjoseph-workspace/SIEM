//! Retention phases R2 and R4 (specs/provigil-retention.md): a retention policy per client database.
//!
//! A policy overrides the global hot days of events and alerts (`SIEM_EVENTS_RETENTION_DAYS`,
//! `SIEM_ALERTS_RETENTION_DAYS`), the warm days (`SIEM_WARM_DAYS`) and the archive period (archive
//! settings). An empty value keeps the global one. Used by db.rs `apply_retention`, the archive pass
//! and the day-partition move.
//!
//! Warm (R2): after its hot days a day moves to the `warm` volume of the `provigil_tiered` storage
//! policy (a second, cheaper disk; the ClickHouse config `provigil-storage.xml`) and stays searchable
//! there for the warm days. Without that policy the warm days stay on the hot disk.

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
    for ddl in [DDL, "ALTER TABLE retention_policies ADD COLUMN IF NOT EXISTS warm_days Nullable(UInt32) AFTER alerts_days"] {
        if let Err(e) = state.db.main().query(&provigil_common::ddl::on_cluster(ddl)).execute().await {
            warn!("retention_policies table: {e}");
        }
    }
}

/// The global warm days (`SIEM_WARM_DAYS`, 0: no warm tier).
pub fn warm_days() -> u32 {
    std::env::var("SIEM_WARM_DAYS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

/// Whether ClickHouse has the tiered storage policy with its warm volume.
pub async fn tiered(root: &clickhouse::Client) -> bool {
    root.query("SELECT count() FROM system.storage_policies WHERE policy_name = ? AND volume_name = 'warm'")
        .bind(crate::db::TIERED_POLICY)
        .fetch_one::<u64>()
        .await
        .unwrap_or(0)
        > 0
}

/// A client's own values; None keeps the global value.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct Policy {
    pub events_days: Option<u32>,
    pub alerts_days: Option<u32>,
    #[serde(default)]
    pub warm_days: Option<u32>,
    pub archive_days: Option<u32>,
}

/// Every client's policy, by database.
pub async fn policies(root: &clickhouse::Client) -> HashMap<String, Policy> {
    let q = format!("SELECT tenant_db, events_days, alerts_days, warm_days, archive_days FROM `{}`.retention_policies FINAL", crate::tenancy::DEFAULT_DB);
    root.query(&q)
        .fetch_all::<PRow>()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.tenant_db, Policy { events_days: r.events_days, alerts_days: r.alerts_days, warm_days: r.warm_days, archive_days: r.archive_days }))
        .collect()
}

#[derive(clickhouse::Row, Deserialize)]
struct PRow {
    tenant_db: String,
    events_days: Option<u32>,
    alerts_days: Option<u32>,
    warm_days: Option<u32>,
    archive_days: Option<u32>,
}

/// A client's days in effect.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Days {
    /// hot days of events and alerts (0: kept for ever)
    pub events: u32,
    pub alerts: u32,
    /// days on the warm volume after the hot days
    pub warm: u32,
    pub archive: u32,
}

impl Days {
    /// Days a table's rows stay searchable (hot + warm; 0: for ever).
    pub fn searchable(&self, hot: u32) -> u32 {
        if hot == 0 { 0 } else { hot + self.warm }
    }
}

pub fn days(map: &HashMap<String, Policy>, db: &str, archive_default: u32) -> Days {
    let p = map.get(db).copied().unwrap_or_default();
    let (events, alerts) = crate::db::retention_days();
    Days { events: p.events_days.unwrap_or(events), alerts: p.alerts_days.unwrap_or(alerts), warm: p.warm_days.unwrap_or_else(warm_days), archive: p.archive_days.unwrap_or(archive_default) }
}

fn check(p: &Policy) -> Result<(), &'static str> {
    if p.events_days.is_some_and(|d| d > 3650) || p.alerts_days.is_some_and(|d| d > 3650) {
        return Err("hot days must be 0-3650 (0 keeps for ever)");
    }
    if p.warm_days.is_some_and(|d| d > 3650) {
        return Err("warm days must be 0-3650");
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
    let dbs: Vec<String> = match only.clone() {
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
            let d = days(&map, db, archive.1);
            json!({ "db": db, "policy": map.get(db).copied().unwrap_or_default(), "events_days": d.events, "alerts_days": d.alerts, "warm_days": d.warm, "archive_days": d.archive })
        })
        .collect();
    let root = state.db.root();
    let tiered = tiered(root).await;
    let mut out = json!({ "defaults": { "events_days": events, "alerts_days": alerts, "warm_days": warm_days(), "archive_days": archive.1, "archive_enabled": archive.0 }, "warm_volume": tiered, "clients": clients });
    if only.is_none() {
        // disk use per tier (the super admin's view)
        let disks: Vec<(String, String, u64, u64, u64)> = root
            .query("SELECT d.name, d.path, d.free_space, d.total_space, ifNull(p.bytes, 0) FROM system.disks d LEFT JOIN (SELECT disk_name, sum(bytes_on_disk) AS bytes FROM system.parts WHERE active GROUP BY disk_name) p ON p.disk_name = d.name ORDER BY d.name")
            .fetch_all()
            .await
            .unwrap_or_default();
        out["disks"] = disks.into_iter().map(|(name, path, free, total, used)| json!({ "name": name, "path": path, "free": free, "total": total, "data": used })).collect();
    }
    Json(out).into_response()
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
        .query("INSERT INTO retention_policies (tenant_db, events_days, alerts_days, warm_days, archive_days, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&db)
        .bind(p.events_days)
        .bind(p.alerts_days)
        .bind(p.warm_days)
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
        m.insert("ndr_acme".to_string(), Policy { events_days: Some(30), alerts_days: None, warm_days: Some(60), archive_days: Some(2555) });
        assert_eq!(days(&m, "ndr_acme", 365), Days { events: 30, alerts, warm: 60, archive: 2555 });
        assert_eq!(days(&m, "ndr_other", 365), Days { events, alerts, warm: warm_days(), archive: 365 });
        assert_eq!(days(&m, "ndr_acme", 365).searchable(30), 90);
        assert_eq!(days(&m, "ndr_acme", 365).searchable(0), 0, "kept for ever stays for ever");
        assert!(check(&Policy { archive_days: Some(0), ..Default::default() }).is_err());
        assert!(check(&Policy { events_days: Some(0), ..Default::default() }).is_ok());
    }
}
