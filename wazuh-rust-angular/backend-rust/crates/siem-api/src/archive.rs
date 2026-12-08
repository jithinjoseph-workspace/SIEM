//! Retention phase R1 (specs/provigil-retention.md): the immutable archive.
//!
//! Each night (and at start), for every client database (`ndr`, `ndr_<id>`) and archived table
//! (`siem_events`, `siem_alerts`, `ndr_events`, `ndr_hits`), every closed day not yet archived goes
//! to S3-compatible object storage:
//! - ClickHouse writes the day as Parquet (zstd) over HTTP; siem-api streams it into a multipart
//!   upload locked in COMPLIANCE mode until the day + the archive period (s3.rs), hashing it;
//! - ClickHouse reads the file back from the store (`s3()`) and its row count must match;
//! - a manifest row (`archive_manifest`) and a locked manifest object record the file, its SHA-256
//!   and a chain hash: SHA-256(previous chain, key, file hash, rows) per client database.
//! A day that gains rows later (a late agent) gets a new full version; old versions stay locked.
//! A day already on the hot disk past its hot period is dropped (`DROP PARTITION`) once archived and
//! verified; the hot TTL stays as a backstop 14 days later (db.rs `apply_retention`).
//! Objects past their lock date are deleted.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration as CDuration, NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tracing::{info, warn};

use crate::s3::{Target, Upload};
use crate::tenancy::AuthCtx;
use crate::AppState;

const DDL: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS archive_target (id String, endpoint String, region String, bucket String, access_key String, secret String, archive_days UInt32, enabled UInt8, updated_by String, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS archive_manifest (db String, tbl String, day Date, version UInt16, object_key String, version_id String, rows UInt64, bytes UInt64, sha256 String, prev_chain String, chain String, manifest_key String, manifest_version_id String, retain_until DateTime('UTC'), exported_at DateTime('UTC'), verified UInt8, verify_note String, deleted UInt8, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (db, tbl, day, version)",
];

pub const TABLES: [&str; 4] = ["siem_events", "siem_alerts", "ndr_events", "ndr_hits"];
/// Hours after midnight (UTC) before a day is closed: agents send buffered events late.
const GRACE_HOURS: i64 = 2;
/// The hot TTL backstop while archiving is on: a day the archive could not take is still dropped,
/// this many days after its hot period.
pub const BACKSTOP_DAYS: u32 = 14;
const PASS_EVERY: Duration = Duration::from_secs(1800);

fn now_ms() -> u64 {
    Utc::now().timestamp_millis() as u64
}

pub(crate) fn sql_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

// ───────────────────────────── settings ─────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret: String,
    pub archive_days: u32,
    pub enabled: bool,
}

impl Config {
    pub(crate) fn target(&self) -> Target {
        Target { endpoint: self.endpoint.trim_end_matches('/').into(), region: self.region.clone(), bucket: self.bucket.clone(), access_key: self.access_key.clone(), secret_key: self.secret.clone() }
    }
}

pub async fn load(state: &AppState) {
    for ddl in DDL {
        if let Err(e) = state.db.main().query(&provigil_common::ddl::on_cluster(ddl)).execute().await {
            warn!("archive table: {e}");
        }
    }
}

async fn config_with(c: &clickhouse::Client) -> Option<Config> {
    let q = format!("SELECT endpoint, region, bucket, access_key, secret, archive_days, enabled FROM `{}`.archive_target FINAL WHERE id = 'default'", crate::tenancy::DEFAULT_DB);
    let (endpoint, region, bucket, access_key, secret, archive_days, enabled) =
        c.query(&q).fetch_optional::<(String, String, String, String, String, u32, u8)>().await.ok().flatten()?;
    Some(Config { endpoint, region, bucket, access_key, secret: crate::secrets::open(&secret), archive_days, enabled: enabled == 1 })
}

/// The stored settings (restore.rs reads the files with them).
pub async fn current(root: &clickhouse::Client) -> Option<Config> {
    config_with(root).await.filter(|c| !c.bucket.is_empty())
}

/// (archiving on, the archive period) for the retention views.
pub async fn settings_summary(root: &clickhouse::Client) -> (bool, u32) {
    config_with(root).await.map(|c| (c.enabled, c.archive_days)).unwrap_or((false, 365))
}

/// The extra hot days while archiving is on (db.rs `apply_retention`).
pub async fn hot_margin(root: &clickhouse::Client) -> u32 {
    if config_with(root).await.is_some_and(|c| c.enabled) {
        BACKSTOP_DAYS
    } else {
        0
    }
}

fn valid_bucket(b: &str) -> bool {
    (3..=63).contains(&b.len()) && b.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.') && !b.starts_with(['-', '.'])
}

fn valid_endpoint(e: &str) -> bool {
    let Some(rest) = e.strip_prefix("https://").or_else(|| e.strip_prefix("http://")) else { return false };
    let host = rest.trim_end_matches('/');
    !host.is_empty() && !host.contains('/') && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

// ───────────────────────────── one day ─────────────────────────────

/// The day expression and the range filter of a table, by its `timestamp` type.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Clock {
    /// UInt64 milliseconds (siem tables)
    Millis,
    /// DateTime / DateTime64 (NDR tables)
    DateTime,
}

pub fn day_filter(clock: Clock, day: NaiveDate) -> String {
    let a = day.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
    let b = a + 86_400;
    match clock {
        Clock::Millis => format!("timestamp >= {} AND timestamp < {}", a * 1000, b * 1000),
        Clock::DateTime => format!("timestamp >= toDateTime({a}, 'UTC') AND timestamp < toDateTime({b}, 'UTC')"),
    }
}

fn day_expr(clock: Clock) -> &'static str {
    match clock {
        Clock::Millis => "toDate(toDateTime(intDiv(timestamp, 1000), 'UTC'))",
        Clock::DateTime => "toDate(timestamp, 'UTC')",
    }
}

pub fn object_key(db: &str, tbl: &str, day: NaiveDate, version: u16) -> String {
    format!("{db}/{tbl}/{}/{tbl}-{}-v{version}.parquet", day.format("%Y/%m/%d"), day.format("%Y%m%d"))
}

pub fn chain(prev: &str, key: &str, sha: &str, rows: u64) -> String {
    hex::encode(Sha256::digest(format!("{prev}\n{key}\n{sha}\n{rows}").as_bytes()))
}

/// The day the lock ends: the day + the archive period + 1 (whole days).
pub fn retain_until(day: NaiveDate, archive_days: u32) -> String {
    (day + CDuration::days(archive_days as i64 + 1)).format("%Y-%m-%dT00:00:00Z").to_string()
}

fn clickhouse_http() -> (String, String, String) {
    (
        std::env::var("CLICKHOUSE_URL").unwrap_or_else(|_| "http://localhost:8123".into()).trim_end_matches('/').to_string(),
        std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "default".into()),
        std::env::var("CLICKHOUSE_PASSWORD").unwrap_or_default(),
    )
}

/// Streams `SELECT * … FORMAT Parquet` of one day into a locked object: (sha256, bytes, version id).
async fn upload_day(t: &Target, key: &str, until: &str, db: &str, tbl: &str, filter: &str) -> Result<(String, u64, String), String> {
    let (url, user, pass) = clickhouse_http();
    let q = format!("SELECT * FROM `{db}`.`{tbl}` WHERE {filter} FORMAT Parquet");
    let r = reqwest::Client::new()
        .post(format!("{url}/?output_format_parquet_compression_method=zstd&max_threads=2&max_execution_time=7200"))
        .header("X-ClickHouse-User", user)
        .header("X-ClickHouse-Key", pass)
        .body(q)
        .send()
        .await
        .map_err(|e| format!("ClickHouse export: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("ClickHouse export ({}): {}", r.status(), r.text().await.unwrap_or_default().chars().take(300).collect::<String>()));
    }
    let mut up = Upload::start(t, key, until).await?;
    let mut r = r;
    loop {
        let res = match r.chunk().await {
            Ok(Some(c)) => up.write(&c).await,
            Ok(None) => break,
            Err(e) => Err(format!("ClickHouse export stream: {e}")),
        };
        if let Err(e) = res {
            up.abort().await;
            return Err(e);
        }
    }
    let bytes = up.bytes;
    let (sha, vid) = up.finish().await?;
    Ok((sha, bytes, vid))
}

/// ClickHouse reads the object back (from `endpoint`, as ClickHouse reaches the store): its row count.
async fn read_back(root: &clickhouse::Client, t: &Target, endpoint: &str, key: &str) -> Result<u64, String> {
    let url = format!("{endpoint}/{}/{}", t.bucket, key);
    let q = format!("SELECT count() FROM s3('{}', '{}', '{}', 'Parquet')", sql_str(&url), sql_str(&t.access_key), sql_str(&t.secret_key));
    root.query(&q).fetch_one::<u64>().await.map_err(|e| format!("read-back: {e}"))
}

struct Latest {
    version: u16,
    rows: u64,
    verified: bool,
}

async fn latest(state: &AppState, db: &str, tbl: &str) -> HashMap<NaiveDate, Latest> {
    let rows: Vec<(String, u16, u64, u8)> = state
        .db
        .main()
        .query("SELECT toString(day), version, rows, verified FROM archive_manifest FINAL WHERE db = ? AND tbl = ? ORDER BY day, version")
        .bind(db)
        .bind(tbl)
        .fetch_all()
        .await
        .unwrap_or_default();
    let mut m = HashMap::new();
    for (d, version, rows, verified) in rows {
        if let Ok(day) = NaiveDate::parse_from_str(&d, "%Y-%m-%d") {
            m.insert(day, Latest { version, rows, verified: verified == 1 });
        }
    }
    m
}

async fn last_chain(state: &AppState, db: &str) -> String {
    state
        .db
        .main()
        .query("SELECT chain FROM archive_manifest FINAL WHERE db = ? ORDER BY exported_at DESC, updated_at DESC LIMIT 1")
        .bind(db)
        .fetch_optional::<String>()
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Archives one day as `version` (a later free version when that key is already taken).
async fn archive_day(state: &AppState, cfg: &Config, archive_days: u32, db: &str, tbl: &str, clock: Clock, day: NaiveDate, mut version: u16) -> Result<(), String> {
    let t = cfg.target();
    let until = retain_until(day, archive_days);
    // a key left by an interrupted run is locked: it cannot be replaced, the next version is used
    let mut key = object_key(db, tbl, day, version);
    while t.head(&key).await?.is_some() {
        version += 1;
        key = object_key(db, tbl, day, version);
    }
    let filter = day_filter(clock, day);
    let counted: u64 = state.db.root().query(&format!("SELECT count() FROM `{db}`.`{tbl}` WHERE {filter}")).fetch_one().await.map_err(|e| e.to_string())?;
    let (sha, bytes, vid) = upload_day(&t, &key, &until, db, tbl, &filter).await?;
    let (rows, verified, note) = match read_back(state.db.root(), &t, &t.endpoint, &key).await {
        Ok(n) if n >= counted => (n, 1u8, String::new()),
        Ok(n) => (n, 0, format!("the file has {n} rows, the day had {counted}")),
        Err(e) => (counted, 0, e),
    };
    let prev = last_chain(state, db).await;
    let ch = chain(&prev, &key, &sha, rows);
    let mkey = format!("{db}/manifest/{tbl}-{}-v{version}.json", day.format("%Y%m%d"));
    let doc = json!({ "db": db, "table": tbl, "day": day.to_string(), "version": version, "object": key, "object_version": vid, "rows": rows, "bytes": bytes,
                      "sha256": sha, "prev_chain": prev, "chain": ch, "retain_until": until, "exported_at": Utc::now().to_rfc3339(), "verified": verified == 1 });
    let mvid = t.put_locked(&mkey, serde_json::to_vec_pretty(&doc).unwrap_or_default(), &until).await?;
    state
        .db
        .main()
        .query("INSERT INTO archive_manifest (db, tbl, day, version, object_key, version_id, rows, bytes, sha256, prev_chain, chain, manifest_key, manifest_version_id, retain_until, exported_at, verified, verify_note, deleted, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, parseDateTimeBestEffort(?), now(), ?, ?, 0, ?)")
        .bind(db)
        .bind(tbl)
        .bind(day.to_string())
        .bind(version)
        .bind(&key)
        .bind(&vid)
        .bind(rows)
        .bind(bytes)
        .bind(&sha)
        .bind(&prev)
        .bind(&ch)
        .bind(&mkey)
        .bind(&mvid)
        .bind(&until)
        .bind(verified)
        .bind(&note)
        .bind(now_ms())
        .execute()
        .await
        .map_err(|e| format!("manifest not saved: {e}"))?;
    info!("archive: {db}.{tbl} {day} v{version}: {rows} rows, {bytes} bytes{}", if verified == 1 { "" } else { " (not verified)" });
    Ok(())
}

// ───────────────────────────── the pass ─────────────────────────────

#[derive(Clone, Default, serde::Serialize)]
pub struct TableStatus {
    pub db: String,
    pub tbl: String,
    pub pending_days: usize,
    pub last_error: String,
    pub last_run: u64,
}

fn status() -> &'static Mutex<HashMap<(String, String), TableStatus>> {
    static S: std::sync::OnceLock<Mutex<HashMap<(String, String), TableStatus>>> = std::sync::OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The day of the last complete pass: the counts read whole tables, so a full pass runs once a day
/// (and again while days are pending or failed, or after a settings change).
static DONE_ON: Mutex<Option<NaiveDate>> = Mutex::new(None);

/// The archived tables: (db, table, clock, partitioned by day, distributed).
async fn tables(state: &AppState) -> Vec<(String, String, Clock, bool, bool)> {
    let rows: Vec<(String, String, String, String, String)> = state
        .db
        .root()
        .query("SELECT t.database, t.name, t.engine, t.partition_key, c.type FROM system.tables t INNER JOIN system.columns c ON c.database = t.database AND c.table = t.name AND c.name = 'timestamp' WHERE t.name IN ('siem_events', 'siem_alerts', 'ndr_events', 'ndr_hits') AND (t.database = ? OR startsWith(t.database, 'ndr_'))")
        .bind(crate::tenancy::DEFAULT_DB)
        .fetch_all()
        .await
        .unwrap_or_default();
    rows.into_iter()
        .map(|(db, tbl, engine, pkey, typ)| {
            let clock = if typ.starts_with("UInt64") { Clock::Millis } else { Clock::DateTime };
            (db, tbl, clock, pkey.contains("toDate"), engine == "Distributed")
        })
        .collect()
}

/// The hot days of a table, with the client's events and alerts days.
fn hot_days(tbl: &str, events: u32, alerts: u32) -> u32 {
    match tbl {
        "siem_events" => events,
        "siem_alerts" => alerts,
        "ndr_events" => 30,
        _ => 90,
    }
}

/// Days to archive: no manifest yet, or more rows now than in the last version.
pub fn due(counts: &[(NaiveDate, u64)], done: &HashMap<NaiveDate, (u16, u64)>, first: NaiveDate, last_closed: NaiveDate) -> Vec<(NaiveDate, u16)> {
    counts
        .iter()
        .filter(|(d, n)| *d >= first && *d <= last_closed && *n > 0)
        .filter_map(|(d, n)| match done.get(d) {
            None => Some((*d, 1)),
            Some((v, rows)) if n > rows => Some((*d, v + 1)),
            _ => None,
        })
        .collect()
}

async fn pass(state: &AppState, force: bool) {
    let Some(cfg) = config_with(state.db.root()).await.filter(|c| c.enabled) else { return };
    let now = Utc::now();
    if !force && *DONE_ON.lock().unwrap() == Some(now.date_naive()) {
        return;
    }
    if RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let mut complete = true;
    let last_closed = (now - CDuration::hours(24 + GRACE_HOURS)).date_naive();
    let policies = crate::retention::policies(state.db.root()).await;
    for (db, tbl, clock, by_day, distributed) in tables(state).await {
        let days = crate::retention::days(&policies, &db, cfg.archive_days);
        let archive_days = days.archive;
        let first = now.date_naive() - CDuration::days(archive_days as i64);
        let since = day_filter(clock, first).split(" AND ").next().unwrap_or("1").to_string();
        let counts: Vec<(String, u64)> = state
            .db
            .root()
            .query(&format!("SELECT toString({}) AS d, count() FROM `{db}`.`{tbl}` WHERE {since} GROUP BY d", day_expr(clock)))
            .fetch_all()
            .await
            .unwrap_or_default();
        let counts: Vec<(NaiveDate, u64)> = counts.into_iter().filter_map(|(d, n)| NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok().map(|d| (d, n))).collect();
        let lat = latest(state, &db, &tbl).await;
        let done: HashMap<NaiveDate, (u16, u64)> = lat.iter().map(|(d, l)| (*d, (l.version, l.rows))).collect();
        let todo = due(&counts, &done, first, last_closed);
        let mut st = TableStatus { db: db.clone(), tbl: tbl.clone(), pending_days: todo.len(), last_error: String::new(), last_run: now_ms() };
        for (day, version) in todo {
            match archive_day(state, &cfg, archive_days, &db, &tbl, clock, day, version).await {
                Ok(()) => st.pending_days -= 1,
                Err(e) => {
                    warn!("archive: {db}.{tbl} {day}: {e}");
                    st.last_error = e;
                    break;
                }
            }
        }
        // archived and verified days past their hot period leave the hot disk
        if by_day && !distributed {
            let lat = latest(state, &db, &tbl).await;
            // a day leaves ClickHouse after its hot and warm days (warm days stay searchable)
            let hot = hot_days(&tbl, days.searchable(days.events), days.searchable(days.alerts));
            let hot_end = now.date_naive() - CDuration::days(hot as i64);
            for (day, n) in &counts {
                if hot > 0 && *day < hot_end && lat.get(day).is_some_and(|l| l.verified && l.rows >= *n) {
                    let sql = provigil_common::ddl::on_cluster(format!("ALTER TABLE `{db}`.`{tbl}` DROP PARTITION ID '{}'", day.format("%Y%m%d")));
                    if let Err(e) = state.db.root().query(&sql).execute().await {
                        warn!("archive: {db}.{tbl} {day} not dropped from the hot disk: {e}");
                    }
                }
            }
        }
        complete &= st.pending_days == 0;
        status().lock().unwrap().insert((db.clone(), tbl.clone()), st);
    }
    sweep(state, &cfg).await;
    // before the grace hours a day is not closed yet: the day's pass waits for them
    if complete && now.time() >= chrono::NaiveTime::from_hms_opt(GRACE_HOURS as u32, 0, 0).unwrap() {
        *DONE_ON.lock().unwrap() = Some(now.date_naive());
    }
    RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Objects past their lock date are deleted (file and manifest object).
async fn sweep(state: &AppState, cfg: &Config) {
    let rows: Vec<(String, String, String, u16, String, String, String, String)> = state
        .db
        .main()
        .query("SELECT db, tbl, toString(day), version, object_key, version_id, manifest_key, manifest_version_id FROM archive_manifest FINAL WHERE deleted = 0 AND retain_until < now() LIMIT 1000")
        .fetch_all()
        .await
        .unwrap_or_default();
    let t = cfg.target();
    for (db, tbl, day, version, key, vid, mkey, mvid) in rows {
        if let Err(e) = async {
            t.delete_version(&key, &vid).await?;
            t.delete_version(&mkey, &mvid).await
        }
        .await
        {
            warn!("archive: {key} not deleted: {e}");
            continue;
        }
        let _ = state
            .db
            .main()
            .query("INSERT INTO archive_manifest SELECT * REPLACE (1 AS deleted, ? AS updated_at) FROM archive_manifest FINAL WHERE db = ? AND tbl = ? AND day = toDate(?) AND version = ?")
            .bind(now_ms())
            .bind(&db)
            .bind(&tbl)
            .bind(&day)
            .bind(version)
            .execute()
            .await;
    }
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        let mut first = true;
        loop {
            if state.db.is_connected() {
                // restores past their date go even while archiving is off
                crate::restore::expire(&state, first).await;
                first = false;
                pass(&state, false).await;
            }
            tokio::time::sleep(PASS_EVERY).await;
        }
    });
}

// ───────────────────────────── API (super admin) ─────────────────────────────

fn refuse() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": "Only the super admin manages the archive" }))).into_response()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

/// `GET /api/admin/archive`: the settings (never the secret) and each table's state.
pub async fn get_config(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    if !ctx.is_super() {
        return refuse();
    }
    let c = config_with(state.db.root()).await.unwrap_or_default();
    let totals: Vec<(String, String, u64, u64, String, u64)> = state
        .db
        .main()
        .query("SELECT db, tbl, count(), sum(bytes), toString(max(day)), countIf(verified = 0) FROM archive_manifest FINAL WHERE deleted = 0 GROUP BY db, tbl ORDER BY db, tbl")
        .fetch_all()
        .await
        .unwrap_or_default();
    let st = status().lock().unwrap().clone();
    let tables: Vec<Value> = totals
        .into_iter()
        .map(|(db, tbl, files, bytes, last_day, unverified)| {
            let s = st.get(&(db.clone(), tbl.clone())).cloned().unwrap_or_default();
            json!({ "db": db, "table": tbl, "files": files, "bytes": bytes, "last_day": last_day, "unverified": unverified, "pending_days": s.pending_days, "last_error": s.last_error, "last_run": s.last_run })
        })
        .collect();
    Json(json!({
        "configured": !c.bucket.is_empty(), "enabled": c.enabled, "endpoint": c.endpoint, "region": c.region, "bucket": c.bucket,
        "access_key": c.access_key, "has_secret": !c.secret.is_empty(), "archive_days": c.archive_days, "backstop_days": BACKSTOP_DAYS, "tables": tables,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct Put {
    endpoint: String,
    #[serde(default = "region")]
    region: String,
    bucket: String,
    access_key: String,
    /// Empty keeps the stored one.
    #[serde(default)]
    secret_key: String,
    archive_days: u32,
    #[serde(default)]
    enabled: bool,
}

fn region() -> String {
    "us-east-1".into()
}

async fn settings(state: &AppState, r: &Put) -> Result<Config, Response> {
    let endpoint = r.endpoint.trim().trim_end_matches('/').to_string();
    if !valid_endpoint(&endpoint) {
        return Err(bad("the endpoint must be http(s)://host[:port], without a path"));
    }
    if !valid_bucket(r.bucket.trim()) {
        return Err(bad("the bucket name must be 3-63 lower-case letters, digits, dots or dashes"));
    }
    if !(1..=3650).contains(&r.archive_days) {
        return Err(bad("the archive period must be 1-3650 days"));
    }
    let secret = if r.secret_key.trim().is_empty() { config_with(state.db.root()).await.map(|c| c.secret).unwrap_or_default() } else { r.secret_key.trim().to_string() };
    if r.access_key.trim().is_empty() || secret.is_empty() {
        return Err(bad("an access key and a secret key are required"));
    }
    Ok(Config { endpoint, region: r.region.trim().to_string(), bucket: r.bucket.trim().into(), access_key: r.access_key.trim().into(), secret, archive_days: r.archive_days, enabled: r.enabled })
}

/// `POST /api/admin/archive/test`: the bucket answers and has Object Lock.
pub async fn test(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(r): Json<Put>) -> Response {
    if !ctx.is_super() {
        return refuse();
    }
    let c = match settings(&state, &r).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match c.target().object_lock_enabled().await {
        Ok(true) => Json(json!({ "ok": true, "object_lock": true })).into_response(),
        Ok(false) => Json(json!({ "ok": false, "object_lock": false, "error": "the bucket has no Object Lock: create a new bucket with Object Lock enabled" })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e })).into_response(),
    }
}

/// `PUT /api/admin/archive` `{endpoint, region?, bucket, access_key, secret_key?, archive_days, enabled}`
pub async fn put_config(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(r): Json<Put>) -> Response {
    if !ctx.is_super() {
        return refuse();
    }
    let c = match settings(&state, &r).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if c.enabled {
        match c.target().object_lock_enabled().await {
            Ok(true) => {}
            Ok(false) => return bad("the bucket has no Object Lock: archiving stays off"),
            Err(e) => return bad(&e),
        }
    }
    let res = state
        .db
        .main()
        .query("INSERT INTO archive_target (id, endpoint, region, bucket, access_key, secret, archive_days, enabled, updated_by, updated_at) VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&c.endpoint)
        .bind(&c.region)
        .bind(&c.bucket)
        .bind(&c.access_key)
        .bind(crate::secrets::seal(&c.secret))
        .bind(c.archive_days)
        .bind(c.enabled as u8)
        .bind(&ctx.username)
        .bind(now_ms())
        .execute()
        .await;
    if let Err(e) = res {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e.to_string() }))).into_response();
    }
    info!("archive settings saved by {} (enabled: {}, {} days)", ctx.username, c.enabled, c.archive_days);
    let st = state.clone();
    tokio::spawn(async move {
        // the hot backstop follows the switch, then the first pass
        crate::db::apply_retention(st.db.root()).await;
        pass(&st, true).await;
    });
    Json(json!({ "status": "ok" })).into_response()
}

#[derive(clickhouse::Row, Deserialize)]
struct MRow {
    db: String,
    tbl: String,
    day: String,
    version: u16,
    object_key: String,
    rows: u64,
    bytes: u64,
    sha256: String,
    prev_chain: String,
    chain: String,
    retain_until: String,
    verified: u8,
    verify_note: String,
    deleted: u8,
}

#[derive(Deserialize)]
pub struct ManifestQuery {
    db: Option<String>,
    limit: Option<u32>,
}

/// `GET /api/admin/archive/manifest?db=&limit=`: the archived files, newest first, and whether each
/// client's chain is unbroken.
pub async fn manifest(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<ManifestQuery>) -> Response {
    if !ctx.is_super() {
        return refuse();
    }
    let rows: Vec<MRow> = state
        .db
        .main()
        .query("SELECT db, tbl, toString(day), version, object_key, rows, bytes, sha256, prev_chain, chain, toString(retain_until), verified, verify_note, deleted FROM archive_manifest FINAL WHERE (? = '' OR db = ?) ORDER BY exported_at, updated_at")
        .bind(q.db.clone().unwrap_or_default())
        .bind(q.db.unwrap_or_default())
        .fetch_all()
        .await
        .unwrap_or_default();
    // each client's chain, in export order
    let mut heads: HashMap<String, String> = HashMap::new();
    let mut broken: Vec<String> = Vec::new();
    for r in &rows {
        let head = heads.get(&r.db).cloned().unwrap_or_default();
        if r.prev_chain != head || chain(&r.prev_chain, &r.object_key, &r.sha256, r.rows) != r.chain {
            broken.push(r.object_key.clone());
        }
        heads.insert(r.db.clone(), r.chain.clone());
    }
    let limit = q.limit.unwrap_or(500).min(5000) as usize;
    let files: Vec<Value> = rows
        .iter()
        .rev()
        .take(limit)
        .map(|r| json!({ "db": r.db, "table": r.tbl, "day": r.day, "version": r.version, "object": r.object_key, "rows": r.rows, "bytes": r.bytes, "sha256": r.sha256, "chain": r.chain, "retain_until": r.retain_until, "verified": r.verified == 1, "note": r.verify_note, "deleted": r.deleted == 1 }))
        .collect();
    Json(json!({ "chain_ok": broken.is_empty(), "broken": broken, "files": files })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn keys_filters_and_lock_dates() {
        assert_eq!(object_key("ndr_acme", "siem_events", d("2026-12-08"), 1), "ndr_acme/siem_events/2026/12/08/siem_events-20261208-v1.parquet");
        assert_eq!(day_filter(Clock::Millis, d("2026-12-08")), "timestamp >= 1796688000000 AND timestamp < 1796774400000");
        assert_eq!(day_filter(Clock::DateTime, d("2026-12-08")), "timestamp >= toDateTime(1796688000, 'UTC') AND timestamp < toDateTime(1796774400, 'UTC')");
        assert_eq!(retain_until(d("2026-12-08"), 365), "2027-12-09T00:00:00Z");
    }

    #[test]
    fn chain_links_each_file_to_the_one_before() {
        let a = chain("", "k1", "s1", 10);
        let b = chain(&a, "k2", "s2", 20);
        assert_ne!(a, b);
        assert_eq!(b, chain(&a, "k2", "s2", 20));
        assert_ne!(b, chain(&a, "k2", "s2", 21), "a changed row count breaks the link");
    }

    #[test]
    fn due_days_new_and_grown_only() {
        let counts = vec![(d("2026-12-01"), 5), (d("2026-12-02"), 7), (d("2026-12-03"), 9), (d("2026-12-04"), 0), (d("2026-12-08"), 3)];
        let mut done = HashMap::new();
        done.insert(d("2026-12-01"), (1u16, 5u64));
        done.insert(d("2026-12-02"), (1, 6));
        // 01 archived, 02 grew (late rows), 03 new, 04 empty, 08 not closed yet
        assert_eq!(due(&counts, &done, d("2026-11-01"), d("2026-12-06")), vec![(d("2026-12-02"), 2), (d("2026-12-03"), 1)]);
        // older than the archive period: skipped
        assert!(due(&counts, &HashMap::new(), d("2026-12-03"), d("2026-12-06")).iter().all(|(x, _)| *x >= d("2026-12-03")));
    }

    /// End to end against a local ClickHouse (127.0.0.1:8123) and an S3 store with Object Lock:
    /// `PV_ARCHIVE_TEST=1 PV_S3=http://127.0.0.1:9100 PV_S3_FROM_CH=http://pv-archive-test:7070
    /// PV_S3_KEY=.. PV_S3_SECRET=.. cargo test --bin siem-api archive::tests::end_to_end -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn end_to_end() {
        if std::env::var("PV_ARCHIVE_TEST").is_err() {
            return;
        }
        let env = |k: &str| std::env::var(k).unwrap();
        let root = clickhouse::Client::default().with_url("http://127.0.0.1:8123");
        let db = "pvarch_test";
        for q in [
            format!("DROP DATABASE IF EXISTS {db}"),
            format!("CREATE DATABASE {db}"),
            // the old layout: no partition
            format!("CREATE TABLE {db}.siem_events (id String, timestamp UInt64, agent_id LowCardinality(String), source LowCardinality(String), location String, message String, raw_metadata String) ENGINE = MergeTree() ORDER BY (timestamp, agent_id)"),
        ] {
            root.query(&q).execute().await.unwrap();
        }
        let today = Utc::now().date_naive();
        let days = [today - CDuration::days(3), today - CDuration::days(2), today - CDuration::days(1)];
        for (i, day) in days.iter().enumerate() {
            let a = day.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp_millis();
            root.query(&format!("INSERT INTO {db}.siem_events SELECT toString(number), {a} + number * 1000, 'a1', 'test', 'l', concat('event ', toString(number)), '{{}}' FROM numbers({})", 1000 * (i + 1)))
                .execute()
                .await
                .unwrap();
        }
        // R0: the table moves to day partitions, nothing lost
        crate::day_partitions::ensure_state(&root).await.unwrap();
        root.query("DELETE FROM ndr.day_partition_migrations WHERE db = 'pvarch_test'").execute().await.ok();
        root.query("DELETE FROM ndr.day_partition_days WHERE db = 'pvarch_test'").execute().await.ok();
        let create: String = root.query("SELECT create_table_query FROM system.tables WHERE database = ? AND name = 'siem_events'").bind(db).fetch_one().await.unwrap();
        crate::day_partitions::migrate(&root, db, "siem_events", &create, 30).await.unwrap();
        let pkey: String = root.query("SELECT partition_key FROM system.tables WHERE database = ? AND name = 'siem_events'").bind(db).fetch_one().await.unwrap();
        assert!(pkey.contains("toDate"), "{pkey}");
        let n: u64 = root.query(&format!("SELECT count() FROM {db}.siem_events")).fetch_one().await.unwrap();
        assert_eq!(n, 6000);
        let left: u64 = root.query("SELECT count() FROM system.tables WHERE database = ? AND name != 'siem_events'").bind(db).fetch_one().await.unwrap();
        assert_eq!(left, 0, "the copy and the stage are dropped");

        // R1: a bucket with Object Lock, one day archived and read back
        let bucket = format!("pv-test-{}", Utc::now().timestamp());
        let t = Target { endpoint: env("PV_S3"), region: "us-east-1".into(), bucket: bucket.clone(), access_key: env("PV_S3_KEY"), secret_key: env("PV_S3_SECRET") };
        let r = t.call("PUT", "", &[], &[("x-amz-bucket-object-lock-enabled", "true".into())], Vec::new()).await.unwrap();
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(t.object_lock_enabled().await.unwrap());
        let day = days[1];
        let key = object_key(db, "siem_events", day, 1);
        let until = retain_until(day, 30);
        let (sha, bytes, vid) = upload_day(&t, &key, &until, db, "siem_events", &day_filter(Clock::Millis, day)).await.unwrap();
        assert_eq!(sha.len(), 64);
        assert!(bytes > 0);
        let rows = read_back(&root, &t, &env("PV_S3_FROM_CH"), &key).await.unwrap();
        assert_eq!(rows, 2000);
        assert!(t.head(&key).await.unwrap().is_some());
        // locked: the version cannot be deleted before its date
        assert!(t.delete_version(&key, &vid).await.is_err(), "a locked version was deleted");
        let mvid = t.put_locked(&format!("{db}/manifest/x.json"), b"{}".to_vec(), &until).await.unwrap();
        assert!(t.delete_version(&format!("{db}/manifest/x.json"), &mvid).await.is_err());

        // R3: the day restored into its own table, a column added since the export gets its default
        root.query(&format!("ALTER TABLE {db}.siem_events ADD COLUMN extra String DEFAULT 'new'")).execute().await.unwrap();
        root.query(&crate::restore::create_sql(db, "siem_events", "0123456789ab")).execute().await.unwrap();
        let dest = format!("`{db}`.`{}`", crate::restore::events_table("0123456789ab"));
        root.query(&crate::restore::load_sql(&dest, &t, &env("PV_S3_FROM_CH"), &key)).execute().await.unwrap();
        let (n, extra): (u64, String) = root.query(&format!("SELECT count(), any(extra) FROM {dest}")).fetch_one().await.unwrap();
        assert_eq!((n, extra.as_str()), (2000, "new"));
        let ttl: String = root.query("SELECT create_table_query FROM system.tables WHERE database = ? AND name = 'siem_events_restored_0123456789ab'").bind(db).fetch_one().await.unwrap();
        assert!(!ttl.contains(" TTL "), "{ttl}");
        // the manifest lookup binds the table list as an array
        let has: u8 = root.query("SELECT has(?, 'siem_events')").bind(vec!["siem_alerts".to_string(), "siem_events".to_string()]).fetch_one().await.unwrap();
        assert_eq!(has, 1);
        root.query(&format!("DROP DATABASE {db}")).execute().await.unwrap();
    }

    #[test]
    fn validates_settings() {
        assert!(valid_endpoint("https://nas.local:9000"));
        assert!(valid_endpoint("http://10.0.0.5:9000/"));
        assert!(!valid_endpoint("ftp://x"));
        assert!(!valid_endpoint("https://x/path"));
        assert!(valid_bucket("provigil-archive"));
        assert!(!valid_bucket("Bad_Bucket"));
        assert!(!valid_bucket("ab"));
    }
}
