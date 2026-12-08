//! Retention phase R3 (specs/provigil-retention.md): restore from the archive.
//!
//! An admin asks for a client's tables over a range of days. Each archived day (its newest version)
//! is read by ClickHouse from the object store into its own table `{db}.{table}_restored_{id}`
//! (plain MergeTree: no TTL, never mixed with live data) and its row count is checked against the
//! manifest. A restore is kept `ARCHIVE_RESTORE_DAYS` (14) days, then its tables are dropped.
//! `archive_restores` is the record of who restored what and when.

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{NaiveDate, Utc};
use serde::Deserialize;
use serde_json::json;
use tracing::{info, warn};

use crate::archive::TABLES;
use crate::tenancy::AuthCtx;
use crate::AppState;

const DDL: &str = "CREATE TABLE IF NOT EXISTS archive_restores (id String, db String, tbls String, from_day Date, to_day Date, files UInt32, bytes UInt64, rows UInt64, status String, error String, requested_by String, created_at DateTime('UTC'), expires_at DateTime('UTC'), updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY id";
/// The most days one restore covers.
const MAX_SPAN_DAYS: i64 = 366;

pub async fn load(state: &AppState) {
    if let Err(e) = state.db.main().query(&provigil_common::ddl::on_cluster(DDL)).execute().await {
        warn!("archive_restores table: {e}");
    }
}

fn keep_days() -> i64 {
    std::env::var("ARCHIVE_RESTORE_DAYS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(14)
}

fn max_bytes() -> u64 {
    std::env::var("ARCHIVE_RESTORE_MAX_GB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(100) << 30
}

fn now_ms() -> u64 {
    Utc::now().timestamp_millis() as u64
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 12 && id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn table_name(tbl: &str, id: &str) -> String {
    format!("{tbl}_restored_{id}")
}

/// The events table of a restore (id checked with `valid_id`).
pub fn events_table(id: &str) -> String {
    table_name("siem_events", id)
}

/// The restore's own table, with the live table's columns and day partitions, never its TTL.
pub fn create_sql(db: &str, tbl: &str, id: &str) -> String {
    format!("CREATE TABLE IF NOT EXISTS `{db}`.`{}` AS `{db}`.`{tbl}` ENGINE = MergeTree ORDER BY timestamp", table_name(tbl, id))
}

/// Reads one archived file into `dest` (ClickHouse reaches the store at `endpoint`).
pub fn load_sql(dest: &str, t: &crate::s3::Target, endpoint: &str, key: &str) -> String {
    let url = format!("{endpoint}/{}/{key}", t.bucket);
    // the file's columns by name: a column added since the export gets its default
    format!(
        "INSERT INTO {dest} SELECT * FROM s3('{}', '{}', '{}', 'Parquet') SETTINGS use_structure_from_insertion_table_in_table_functions = 1, input_format_parquet_allow_missing_columns = 1",
        crate::archive::sql_str(&url),
        crate::archive::sql_str(&t.access_key),
        crate::archive::sql_str(&t.secret_key)
    )
}

#[derive(Clone, clickhouse::Row, Deserialize, serde::Serialize)]
struct Restore {
    id: String,
    db: String,
    tbls: String,
    from_day: String,
    to_day: String,
    files: u32,
    bytes: u64,
    rows: u64,
    status: String,
    error: String,
    requested_by: String,
    created_at: String,
    expires_at: String,
}

const COLS: &str = "id, db, tbls, toString(from_day), toString(to_day), files, bytes, rows, status, error, requested_by, toString(created_at), toString(expires_at)";

async fn save(state: &AppState, r: &Restore) {
    let res = state
        .db
        .main()
        .query("INSERT INTO archive_restores (id, db, tbls, from_day, to_day, files, bytes, rows, status, error, requested_by, created_at, expires_at, updated_at) VALUES (?, ?, ?, toDate(?), toDate(?), ?, ?, ?, ?, ?, ?, parseDateTimeBestEffort(?), parseDateTimeBestEffort(?), ?)")
        .bind(&r.id)
        .bind(&r.db)
        .bind(&r.tbls)
        .bind(&r.from_day)
        .bind(&r.to_day)
        .bind(r.files)
        .bind(r.bytes)
        .bind(r.rows)
        .bind(&r.status)
        .bind(&r.error)
        .bind(&r.requested_by)
        .bind(&r.created_at)
        .bind(&r.expires_at)
        .bind(now_ms())
        .execute()
        .await;
    if let Err(e) = res {
        warn!("restore {}: not recorded: {e}", r.id);
    }
}

async fn get(state: &AppState, id: &str) -> Option<Restore> {
    state.db.main().query(&format!("SELECT {COLS} FROM archive_restores FINAL WHERE id = ?")).bind(id).fetch_optional().await.ok().flatten()
}

/// The database of a ready restore the caller may read (a super admin any, others their own).
pub async fn db_of(state: &AppState, ctx: &AuthCtx, id: &str) -> Option<String> {
    if !valid_id(id) {
        return None;
    }
    let r = get(state, id).await.filter(|r| r.status == "ready")?;
    (ctx.is_super() || r.db == crate::tenancy::tenant_db_name(&ctx.scope())).then_some(r.db)
}

async fn drop_tables(state: &AppState, r: &Restore) {
    for tbl in r.tbls.split(',').filter(|t| !t.is_empty()) {
        let sql = format!("DROP TABLE IF EXISTS `{}`.`{}`", r.db, table_name(tbl, &r.id));
        if let Err(e) = state.db.root().query(&sql).execute().await {
            warn!("restore {}: {sql}: {e}", r.id);
        }
    }
}

/// The files of a restore: the newest version of each archived day, (table, key, rows, bytes).
async fn files(state: &AppState, db: &str, tbls: &[String], from: NaiveDate, to: NaiveDate) -> Vec<(String, String, u64, u64)> {
    state
        .db
        .main()
        .query("SELECT tbl, argMax(object_key, version), argMax(rows, version), argMax(bytes, version) FROM archive_manifest FINAL WHERE db = ? AND has(?, tbl) AND day BETWEEN toDate(?) AND toDate(?) AND deleted = 0 GROUP BY tbl, day ORDER BY tbl, day")
        .bind(db)
        .bind(tbls)
        .bind(from.to_string())
        .bind(to.to_string())
        .fetch_all()
        .await
        .unwrap_or_default()
}

/// Loads the files into the restore's tables; the job runs in the background.
async fn run(state: AppState, mut r: Restore, list: Vec<(String, String, u64, u64)>) {
    let res: Result<u64, String> = async {
        let cfg = crate::archive::current(state.db.root()).await.ok_or("the archive is not configured")?;
        let t = cfg.target();
        let mut total = 0;
        for tbl in r.tbls.split(',') {
            state.db.root().query(&create_sql(&r.db, tbl, &r.id)).execute().await.map_err(|e| format!("{tbl}: {e}"))?;
        }
        for (tbl, key, rows, _) in &list {
            let dest = format!("`{}`.`{}`", r.db, table_name(tbl, &r.id));
            let before: u64 = state.db.root().query(&format!("SELECT count() FROM {dest}")).fetch_one().await.map_err(|e| e.to_string())?;
            let sql = load_sql(&dest, &t, &t.endpoint, key);
            state.db.root().query(&sql).execute().await.map_err(|e| format!("{key}: {e}"))?;
            let after: u64 = state.db.root().query(&format!("SELECT count() FROM {dest}")).fetch_one().await.map_err(|e| e.to_string())?;
            if after - before != *rows {
                return Err(format!("{key}: {} rows read, the manifest says {rows}", after - before));
            }
            total += rows;
        }
        Ok(total)
    }
    .await;
    match res {
        Ok(rows) => {
            r.rows = rows;
            r.status = "ready".into();
            info!("restore {} of {} ({}, {} to {}): {rows} rows", r.id, r.db, r.tbls, r.from_day, r.to_day);
        }
        Err(e) => {
            warn!("restore {} failed: {e}", r.id);
            drop_tables(&state, &r).await;
            r.status = "failed".into();
            r.error = e;
        }
    }
    save(&state, &r).await;
}

/// Drops restores past their date, and the tables of jobs a restart cut short.
pub async fn expire(state: &AppState, at_start: bool) {
    let q = format!("SELECT {COLS} FROM archive_restores FINAL WHERE (status IN ('ready', 'failed') AND expires_at < now()) OR (? AND status = 'running')");
    let rows: Vec<Restore> = state.db.main().query(&q).bind(at_start).fetch_all().await.unwrap_or_default();
    for mut r in rows {
        drop_tables(state, &r).await;
        if r.status == "running" {
            r.status = "failed".into();
            r.error = "siem-api restarted during the restore: start it again".into();
        } else {
            r.status = "expired".into();
        }
        save(state, &r).await;
    }
}

// ───────────────────────────── API ─────────────────────────────

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn allowed(ctx: &AuthCtx) -> bool {
    ctx.is_super() || ctx.is_tenant_admin()
}

#[derive(Deserialize)]
pub struct Ask {
    tables: Vec<String>,
    from: NaiveDate,
    to: NaiveDate,
    /// a super admin's choice of client database; others always restore their own
    #[serde(default)]
    db: String,
}

/// `POST /api/siem/archive/restore` `{tables, from, to, db?}`: the caller's client (a super admin
/// may name the database).
pub async fn start(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(a): Json<Ask>) -> Response {
    if !allowed(&ctx) {
        return err(StatusCode::FORBIDDEN, "Only an admin restores from the archive");
    }
    let mut tbls: Vec<String> = a.tables.iter().filter(|t| TABLES.contains(&t.as_str())).cloned().collect();
    tbls.sort();
    tbls.dedup();
    if tbls.is_empty() || tbls.len() != a.tables.len() {
        return err(StatusCode::BAD_REQUEST, format!("tables must be among {}", TABLES.join(", ")));
    }
    if a.from > a.to || (a.to - a.from).num_days() >= MAX_SPAN_DAYS {
        return err(StatusCode::BAD_REQUEST, format!("from must be on or before to, at most {MAX_SPAN_DAYS} days"));
    }
    let db = if ctx.is_super() && !a.db.is_empty() { a.db.clone() } else { crate::tenancy::tenant_db_name(&ctx.scope()) };
    // the database only ever comes from the manifest lookup below: unknown names find no files
    let list = files(&state, &db, &tbls, a.from, a.to).await;
    if list.is_empty() {
        return err(StatusCode::NOT_FOUND, "nothing is archived for these tables and days");
    }
    let bytes: u64 = list.iter().map(|f| f.3).sum();
    if bytes > max_bytes() {
        return err(StatusCode::BAD_REQUEST, format!("{} GB of archive files: more than the {} GB a restore may read (ARCHIVE_RESTORE_MAX_GB); pick fewer days", bytes >> 30, max_bytes() >> 30));
    }
    let running: u64 = state.db.main().query("SELECT count() FROM archive_restores FINAL WHERE db = ? AND status = 'running'").bind(&db).fetch_one().await.unwrap_or(0);
    if running > 0 {
        return err(StatusCode::CONFLICT, "a restore of this client is already running");
    }
    let now = Utc::now();
    let r = Restore {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
        db,
        tbls: tbls.join(","),
        from_day: a.from.to_string(),
        to_day: a.to.to_string(),
        files: list.len() as u32,
        bytes,
        rows: 0,
        status: "running".into(),
        error: String::new(),
        requested_by: ctx.username.clone(),
        created_at: now.format("%Y-%m-%d %H:%M:%S").to_string(),
        expires_at: (now + chrono::Duration::days(keep_days())).format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    save(&state, &r).await;
    info!("restore {} asked by {}: {} {} to {} ({} files, {bytes} bytes)", r.id, ctx.username, r.db, r.from_day, r.to_day, r.files);
    let out = json!({ "id": r.id, "files": r.files, "bytes": r.bytes, "expires_at": r.expires_at });
    tokio::spawn(run(state, r, list));
    (StatusCode::ACCEPTED, Json(out)).into_response()
}

/// `GET /api/siem/archive/restores`: a super admin sees every client's, a tenant admin their own.
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    if !allowed(&ctx) {
        return err(StatusCode::FORBIDDEN, "Only an admin sees restores");
    }
    let only = if ctx.is_super() { String::new() } else { crate::tenancy::tenant_db_name(&ctx.scope()) };
    let rows: Vec<Restore> = state
        .db
        .main()
        .query(&format!("SELECT {COLS} FROM archive_restores FINAL WHERE (? = '' OR db = ?) ORDER BY created_at DESC LIMIT 200"))
        .bind(&only)
        .bind(&only)
        .fetch_all()
        .await
        .unwrap_or_default();
    Json(json!({ "keep_days": keep_days(), "max_gb": max_bytes() >> 30, "restores": rows })).into_response()
}

/// `DELETE /api/siem/archive/restores/{id}`: drops the restored tables now.
pub async fn remove(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    if !allowed(&ctx) || !valid_id(&id) {
        return err(StatusCode::FORBIDDEN, "Only an admin removes restores");
    }
    let Some(mut r) = get(&state, &id).await else { return err(StatusCode::NOT_FOUND, "no such restore") };
    if !ctx.is_super() && r.db != crate::tenancy::tenant_db_name(&ctx.scope()) {
        return err(StatusCode::NOT_FOUND, "no such restore");
    }
    if r.status == "running" {
        return err(StatusCode::CONFLICT, "the restore is still running");
    }
    drop_tables(&state, &r).await;
    r.status = "removed".into();
    save(&state, &r).await;
    info!("restore {id} removed by {}", ctx.username);
    Json(json!({ "status": "ok" })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_tables() {
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        assert!(valid_id(&id));
        assert!(!valid_id("abc"));
        assert!(!valid_id("0123456789aB"));
        assert!(!valid_id("01234567`9ab"));
        assert_eq!(events_table("0123456789ab"), "siem_events_restored_0123456789ab");
    }
}
