//! Build your own model (specs/ndr-ml.md, part 2): a client admin picks host features (the 12
//! built-in ones and counts of their own over the network events), an algorithm (isolation
//! forest, or distance from the host's k-means peer group), a time window and a threshold;
//! previews which hosts it would flag; and turns it on. Enabled models run with the hourly ML pass
//! and their flagged hosts can become detections (`custom-model`, one per host per model per day).
//! Models are stored per client in `{db}.settings` under `ml_custom_models`.
//!
//! `GET|PUT /api/ml/custom-models`, `POST /api/ml/custom-models/preview`.

use axum::{extract::State, Json};
use chrono::Utc;
use clickhouse::Row;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::algo;
use crate::api::{extract_claims, AppState};
use crate::detection::multiflow::{is_private, sensor_for};
use crate::storage::clickhouse::{sql_escape_pub as esc, tenant_db_pub as db_for, NdrHit};
use crate::storage::ClickhouseStorage;

const KEY: &str = "ml_custom_models";
const MAX_MODELS: usize = 20;
const MAX_FEATURES: usize = 16;
const MIN_HOSTS: usize = 20;
const SEED: u64 = 0x0c05_7041;

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Feature {
    #[serde(default)]
    pub name: String,
    /// a built-in feature (`connections`, ..., see `builtin`) or "custom"
    #[serde(default)]
    pub base: String,
    /// custom: count | destinations | ports | bytes_out | bytes_in
    #[serde(default)]
    pub agg: String,
    /// custom: Zeek log name (conn, dns, ssl, smb_files, ...), empty = any
    #[serde(default)]
    pub event_type: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub external_only: bool,
    #[serde(default)]
    pub failed_only: bool,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Flagged {
    pub ip: String,
    pub score: f64,
    pub reasons: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Model {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub features: Vec<Feature>,
    /// isolation | peers
    #[serde(default)]
    pub algorithm: String,
    /// 24 or 168
    #[serde(default)]
    pub window_hours: u32,
    /// isolation: score from which a host is flagged (0.5 = ordinary); peers: times the group's
    /// 95th percentile distance
    #[serde(default)]
    pub threshold: f64,
    #[serde(default)]
    pub min_connections: u64,
    /// flagged hosts become detections
    #[serde(default)]
    pub create_detections: bool,
    // last run
    #[serde(default)]
    pub last_run: i64,
    #[serde(default)]
    pub hosts: usize,
    #[serde(default)]
    pub flagged: Vec<Flagged>,
}

/// SQL of a built-in feature and whether it is a share (0..1).
fn builtin(name: &str, ext: &str) -> Option<(String, bool)> {
    let conn = "event_type = 'conn'";
    let failed = "JSONExtractString(raw, 'conn_state') IN ('S0', 'REJ', 'RSTOS0', 'RSTRH', 'SH', 'SHR', 'OTH')";
    let share = |a: String, b: &str| format!("if({b} = 0, 0, {a} / {b})");
    Some(match name {
        "connections" => (format!("countIf({conn})"), false),
        "bytes_out" => (format!("sumIf(JSONExtractUInt(raw, 'orig_bytes'), {conn})"), false),
        "bytes_in" => (format!("sumIf(JSONExtractUInt(raw, 'resp_bytes'), {conn})"), false),
        "destinations" => (format!("uniqIf(dst_ip, {conn})"), false),
        "dst_ports" => (format!("uniqIf(dst_port, {conn})"), false),
        "external_destinations" => (format!("uniqIf(dst_ip, {conn} AND dst_ip != '' AND NOT {ext})"), false),
        "failed_share" => (share(format!("countIf({conn} AND {failed})"), &format!("countIf({conn})")), true),
        "night_share" => (share("countIf(toHour(timestamp) >= 23 OR toHour(timestamp) < 5)".into(), "count()"), true),
        "dns_lookups" => ("countIf(event_type = 'dns')".into(), false),
        "nxdomain_share" => (share("countIf(event_type = 'dns' AND JSONExtractString(raw, 'rcode_name') = 'NXDOMAIN')".into(), "countIf(event_type = 'dns')"), true),
        "app_protocols" => (format!("uniqIf(JSONExtractString(raw, 'service'), {conn} AND JSONExtractString(raw, 'service') != '')"), false),
        "admin_sessions" => ("countIf(event_type IN ('rdp', 'ssh', 'smb_files', 'smb_mapping', 'dce_rpc', 'kerberos', 'ntlm'))".into(), false),
        _ => return None,
    })
}

/// SQL of one feature (an expression giving a Float64) and whether it is a share.
pub(crate) fn feature_sql(f: &Feature) -> Result<(String, bool), String> {
    let ext = is_private("dst_ip");
    if f.base != "custom" {
        let (s, ratio) = builtin(&f.base, &ext).ok_or_else(|| format!("unknown feature '{}'", f.base))?;
        return Ok((format!("toFloat64({s})"), ratio));
    }
    if !f.event_type.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return Err(format!("'{}': the log name may only hold a-z, 0-9 and _", f.name));
    }
    let mut cond = vec!["1".to_string()];
    if !f.event_type.is_empty() {
        cond.push(format!("event_type = '{}'", f.event_type));
    }
    if f.dst_port > 0 {
        cond.push(format!("dst_port = {}", f.dst_port));
    }
    if f.external_only {
        cond.push(format!("dst_ip != '' AND NOT {ext}"));
    }
    if f.failed_only {
        cond.push("JSONExtractString(raw, 'conn_state') IN ('S0', 'REJ', 'RSTOS0', 'RSTRH', 'SH', 'SHR', 'OTH')".into());
    }
    let c = cond.join(" AND ");
    let s = match f.agg.as_str() {
        "count" => format!("countIf({c})"),
        "destinations" => format!("uniqIf(dst_ip, {c})"),
        "ports" => format!("uniqIf(dst_port, {c})"),
        "bytes_out" => format!("sumIf(JSONExtractUInt(raw, 'orig_bytes'), {c})"),
        "bytes_in" => format!("sumIf(JSONExtractUInt(raw, 'resp_bytes'), {c})"),
        _ => return Err(format!("'{}': unknown measure '{}'", f.name, f.agg)),
    };
    Ok((format!("toFloat64({s})"), false))
}

/// The query giving each internal host's feature vector.
pub(crate) fn model_sql(m: &Model, tenant: &str) -> Result<(String, Vec<bool>), String> {
    if m.features.is_empty() || m.features.len() > MAX_FEATURES {
        return Err(format!("A model needs 1 to {MAX_FEATURES} features"));
    }
    let parts: Vec<(String, bool)> = m.features.iter().map(feature_sql).collect::<Result<_, _>>()?;
    let cols = parts.iter().map(|p| p.0.as_str()).collect::<Vec<_>>().join(", ");
    let hours = if m.window_hours >= 168 { 168 } else { 24 };
    let sql = format!(
        "SELECT src_ip, [{cols}] AS v FROM {db}.ndr_events \
         WHERE source = 'agent-z' AND tenant_id = '{t}' AND timestamp >= now() - INTERVAL {hours} HOUR AND src_ip != '' AND {prv} \
         GROUP BY src_ip HAVING countIf(event_type = 'conn') >= {min} ORDER BY count() DESC LIMIT 20000",
        db = db_for(tenant), t = esc(tenant), prv = is_private("src_ip"), min = m.min_connections.max(1),
    );
    Ok((sql, parts.into_iter().map(|p| p.1).collect()))
}

/// Scores hosts: (score per host, flagged per host, z-scores). Empty below MIN_HOSTS.
pub(crate) fn score(m: &Model, rows: &[Vec<f64>], ratio: &[bool]) -> (Vec<f64>, Vec<bool>, Vec<Vec<f64>>) {
    if rows.len() < MIN_HOSTS {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let t: Vec<Vec<f64>> = rows.iter().map(|r| r.iter().zip(ratio).map(|(v, r)| if *r { *v } else { v.max(0.0).ln_1p() }).collect()).collect();
    let floor: Vec<f64> = ratio.iter().map(|r| if *r { 0.1 } else { 0.5 }).collect();
    let (z, _) = algo::robust_scale(&t, &floor);
    if m.algorithm == "peers" {
        let (centroids, groups) = algo::best_kmeans(&z, 8, 2000, SEED);
        let dist: Vec<f64> = z.iter().zip(&groups).map(|(p, g)| p.iter().zip(&centroids[*g]).map(|(a, b)| (a - b) * (a - b)).sum::<f64>().sqrt()).collect();
        let q95: Vec<f64> = (0..centroids.len()).map(|g| {
            let mut d: Vec<f64> = dist.iter().zip(&groups).filter(|(_, x)| **x == g).map(|(d, _)| *d).collect();
            d.sort_by(|a, b| a.total_cmp(b));
            d.get(((d.len() as f64 * 0.95) as usize).min(d.len().saturating_sub(1))).copied().unwrap_or(0.0).max(1.0)
        }).collect();
        let k = if m.threshold > 0.0 { m.threshold } else { 1.5 };
        // a host in a group of fewer than 5 (often alone) is measured against the nearest real group
        let size: Vec<usize> = (0..centroids.len()).map(|g| groups.iter().filter(|x| **x == g).count()).collect();
        let real: Vec<usize> = (0..centroids.len()).filter(|g| size[*g] >= 5).collect();
        let ratio: Vec<f64> = z.iter().zip(&groups).zip(&dist).map(|((p, g), d)| {
            if size[*g] >= 5 || real.is_empty() {
                return d / q95[*g];
            }
            real.iter().map(|r| {
                let dr = p.iter().zip(&centroids[*r]).map(|(a, b)| (a - b) * (a - b)).sum::<f64>().sqrt();
                dr / q95[*r]
            }).fold(f64::INFINITY, f64::min)
        }).collect();
        let flagged = ratio.iter().map(|r| *r > k).collect();
        (ratio, flagged, z)
    } else {
        let forest = algo::IsolationForest::fit(&z, 100, 256, SEED);
        let s: Vec<f64> = z.iter().map(|p| forest.score(p)).collect();
        let th = if m.threshold > 0.0 { m.threshold } else { 0.62 };
        let flagged = s.iter().map(|x| *x >= th).collect();
        (s, flagged, z)
    }
}

#[derive(Row, Deserialize)]
struct VecRow {
    src_ip: String,
    v: Vec<f64>,
}

/// Runs a model: every host scored, the flagged ones (most unusual first, at most 200) with reasons.
async fn evaluate(ch: &ClickhouseStorage, tenant: &str, m: &Model) -> anyhow::Result<(usize, Vec<Flagged>)> {
    let (sql, ratio) = model_sql(m, tenant).map_err(anyhow::Error::msg)?;
    let rows = ch.client.query(&sql).fetch_all::<VecRow>().await?;
    let vecs: Vec<Vec<f64>> = rows.iter().map(|r| r.v.clone()).collect();
    let (m2, r2) = (m.clone(), ratio.clone());
    let (scores, flagged, z) = tokio::task::spawn_blocking(move || score(&m2, &vecs, &r2)).await?;
    let mut out: Vec<Flagged> = rows.iter().enumerate().filter(|(i, _)| flagged.get(*i).copied().unwrap_or(false)).map(|(i, r)| {
        let mut high: Vec<(usize, f64)> = z[i].iter().copied().enumerate().filter(|(_, v)| *v >= 3.0).collect();
        high.sort_by(|a, b| b.1.total_cmp(&a.1));
        let reasons = high.iter().take(3).map(|(d, zv)| format!("{} is {:.1} robust standard deviations above the typical host ({})", m.features[*d].name, zv, fmt(r.v[*d], ratio[*d]))).collect();
        Flagged { ip: r.src_ip.clone(), score: scores[i], reasons }
    }).collect();
    out.sort_by(|a, b| b.score.total_cmp(&a.score));
    out.truncate(200);
    Ok((rows.len(), out))
}

fn fmt(v: f64, ratio: bool) -> String {
    if ratio { format!("{:.0}%", v * 100.0) } else { format!("{v:.0}") }
}

async fn load(ch: &ClickhouseStorage, tenant: &str) -> Vec<Model> {
    let q = format!("SELECT value FROM {}.settings FINAL WHERE key = '{KEY}' LIMIT 1", db_for(tenant));
    ch.client.query(&q).fetch_optional::<String>().await.ok().flatten()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

async fn store(ch: &ClickhouseStorage, tenant: &str, ms: &[Model]) -> anyhow::Result<()> {
    ch.save_setting_by_tenant(KEY, &serde_json::to_string(ms)?, tenant).await
}

/// The hourly pass: every enabled model, its results stored, detections when asked.
pub async fn run_tenant(ch: &ClickhouseStorage, tenant: &str) -> anyhow::Result<usize> {
    let models = load(ch, tenant).await;
    if !models.iter().any(|m| m.enabled) {
        return Ok(0);
    }
    let (now, mut detections) = (Utc::now(), 0);
    let mut results = Vec::new();
    for m in models.iter().filter(|m| m.enabled) {
        match evaluate(ch, tenant, m).await {
            Ok((hosts, flagged)) => {
                if m.create_detections {
                    detections += emit(ch, tenant, m, &flagged, hosts).await;
                }
                results.push((m.id.clone(), hosts, flagged));
            }
            Err(e) => tracing::warn!("ml custom model '{}' [{}]: {}", m.name, tenant, e),
        }
    }
    // re-read so an admin's edit during the run is kept
    let mut ms = load(ch, tenant).await;
    for m in ms.iter_mut() {
        if let Some((_, hosts, flagged)) = results.iter().find(|r| r.0 == m.id) {
            (m.last_run, m.hosts, m.flagged) = (now.timestamp(), *hosts, flagged.clone());
        }
    }
    store(ch, tenant, &ms).await?;
    Ok(detections)
}

async fn emit(ch: &ClickhouseStorage, tenant: &str, m: &Model, flagged: &[Flagged], hosts: usize) -> usize {
    let now = Utc::now();
    let (ts, day, db) = (now.timestamp() as u32, now.format("%Y%m%d"), db_for(tenant));
    let mut n = 0;
    for f in flagged.iter().take(50) {
        let score = 65.0_f32;
        let mut reasons = vec![format!("Your model '{}' flagged this host among {} hosts (score {:.2}).", m.name, hosts, f.score)];
        reasons.extend(f.reasons.iter().cloned());
        let hit = NdrHit {
            timestamp: ts,
            community_id: format!("cm-{}-{}-{day}", m.id.chars().take(8).collect::<String>(), f.ip),
            src_ip: f.ip.clone(),
            dst_ip: String::new(),
            score,
            severity: "medium".to_string(),
            tags: vec!["custom-model".to_string(), format!("model:{}", m.name)],
            sigma_hits: vec![],
            threat_intel: 0,
            src_country: String::new(),
            dst_country: String::new(),
            tenant_id: tenant.to_string(),
            correlation_status: "ml".to_string(),
            agent_z_details: "{}".to_string(),
            agent_s_details: "{}".to_string(),
            corroborated_at: 0,
            agent_s_rule_id: String::new(),
            agent_s_category: String::new(),
            updated_at: ts,
            sensor_id: sensor_for(ch, &db, tenant, &f.ip).await,
            reasons,
        };
        match ch.insert_hit_for_tenant(hit, tenant).await {
            Ok(_) => n += 1,
            Err(e) => tracing::warn!("ml custom model detection for {} [{}]: {}", f.ip, tenant, e),
        }
    }
    n
}

fn is_admin(role: &str) -> bool {
    matches!(role, "super_admin" | "tenant_admin" | "admin")
}

/// Checks a model from the console; keeps the last run of an unchanged one.
fn prepare(mut m: Model, old: &[Model]) -> Result<Model, String> {
    m.name = m.name.trim().chars().take(60).collect();
    if m.name.is_empty() {
        return Err("Every model needs a name".into());
    }
    if !matches!(m.algorithm.as_str(), "isolation" | "peers") {
        return Err(format!("'{}': the algorithm must be isolation or peers", m.name));
    }
    for f in m.features.iter_mut() {
        f.name = if f.name.trim().is_empty() { f.base.clone() } else { f.name.trim().chars().take(60).collect() };
    }
    model_sql(&m, "check").map_err(|e| format!("'{}': {e}", m.name))?;
    m.window_hours = if m.window_hours >= 168 { 168 } else { 24 };
    m.threshold = m.threshold.clamp(0.0, 10.0);
    if m.id.is_empty() {
        m.id = uuid::Uuid::new_v4().to_string();
    }
    if let Some(o) = old.iter().find(|o| o.id == m.id) {
        (m.last_run, m.hosts, m.flagged) = (o.last_run, o.hosts, o.flagged.clone());
    }
    Ok(m)
}

/// `GET /api/ml/custom-models`
pub async fn get_models(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Json<Value> {
    let Some(c) = extract_claims(&headers) else {
        return Json(json!({ "status": "error", "message": "Unauthorized" }));
    };
    Json(json!({ "status": "ok", "models": load(&state.ch_storage, &c.tenant_id).await, "can_edit": is_admin(&c.role) }))
}

#[derive(Deserialize)]
pub struct PutBody {
    models: Vec<Model>,
}

/// `PUT /api/ml/custom-models` (client admin): the whole list.
pub async fn put_models(State(state): State<AppState>, headers: axum::http::HeaderMap, Json(b): Json<PutBody>) -> Json<Value> {
    let Some(c) = extract_claims(&headers).filter(|c| is_admin(&c.role)) else {
        return Json(json!({ "status": "error", "message": "Only a client admin changes models" }));
    };
    if b.models.len() > MAX_MODELS {
        return Json(json!({ "status": "error", "message": format!("At most {MAX_MODELS} models") }));
    }
    let old = load(&state.ch_storage, &c.tenant_id).await;
    let mut ms = Vec::new();
    for m in b.models {
        match prepare(m, &old) {
            Ok(m) => ms.push(m),
            Err(e) => return Json(json!({ "status": "error", "message": e })),
        }
    }
    match store(&state.ch_storage, &c.tenant_id, &ms).await {
        Ok(()) => Json(json!({ "status": "ok", "models": ms })),
        Err(e) => Json(json!({ "status": "error", "message": e.to_string() })),
    }
}

/// `POST /api/ml/custom-models/preview` `{model}`: runs it now on the client's data; nothing stored.
pub async fn preview(State(state): State<AppState>, headers: axum::http::HeaderMap, Json(m): Json<Model>) -> Json<Value> {
    let Some(c) = extract_claims(&headers) else {
        return Json(json!({ "status": "error", "message": "Unauthorized" }));
    };
    let m = match prepare(m, &[]) {
        Ok(m) => m,
        Err(e) => return Json(json!({ "status": "error", "message": e })),
    };
    match evaluate(&state.ch_storage, &c.tenant_id, &m).await {
        Ok((hosts, flagged)) if hosts < MIN_HOSTS => Json(json!({ "status": "ok", "hosts": hosts, "flagged": flagged,
            "note": format!("Only {hosts} hosts matched; a model needs at least {MIN_HOSTS} to compare.") })),
        Ok((hosts, flagged)) => Json(json!({ "status": "ok", "hosts": hosts, "flagged": flagged })),
        Err(e) => Json(json!({ "status": "error", "message": e.to_string() })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feat(base: &str) -> Feature {
        Feature { name: base.into(), base: base.into(), ..Default::default() }
    }

    #[test]
    fn features_and_scoring() {
        assert!(feature_sql(&feat("connections")).unwrap().0.contains("countIf(event_type = 'conn')"));
        assert!(feature_sql(&feat("drop table")).is_err());
        let smb = Feature { name: "smb".into(), base: "custom".into(), agg: "destinations".into(), event_type: "smb_files".into(), dst_port: 445, ..Default::default() };
        assert!(feature_sql(&smb).unwrap().0.contains("event_type = 'smb_files' AND dst_port = 445"));
        assert!(feature_sql(&Feature { event_type: "x' OR 1=1 --".into(), ..smb.clone() }).is_err());
        assert!(feature_sql(&Feature { agg: "sum(raw)".into(), ..smb.clone() }).is_err());
        let m = Model { name: "m".into(), algorithm: "isolation".into(), features: vec![feat("connections"), smb], ..Default::default() };
        assert!(model_sql(&m, "acme").unwrap().0.contains("INTERVAL 24 HOUR"));
        // 40 ordinary hosts and one that stands out: only it is flagged, by either algorithm
        let mut rows: Vec<Vec<f64>> = (0..40).map(|i| vec![100.0 + (i % 7) as f64 * 5.0, 2.0 + (i % 3) as f64]).collect();
        rows.push(vec![5000.0, 300.0]);
        for algorithm in ["isolation", "peers"] {
            let (s, f, _) = score(&Model { algorithm: algorithm.into(), ..m.clone() }, &rows, &[false, false]);
            assert!(f[40], "{algorithm}: {}", s[40]);
            assert!(f.iter().filter(|x| **x).count() <= 3, "{algorithm}");
        }
        assert!(score(&m, &rows[..10], &[false, false]).0.is_empty());
    }
}
