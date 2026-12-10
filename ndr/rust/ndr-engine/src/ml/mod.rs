//! Network machine learning (specs/ndr-ml.md), every hour per client, on the elected leader:
//!
//! 1. **Features**: for each internal host that made 10+ connections in the last 24 hours, 12
//!    numbers from its Zeek logs (connections, bytes out and in, distinct destinations, ports,
//!    external addresses, failed-connection share, night-time share, DNS lookups, non-existent
//!    names share, application protocols, remote-admin / Windows sessions).
//! 2. **Unsupervised anomaly detection**: an isolation forest over the robust z-scores of all of
//!    the client's hosts; no labels, no fixed thresholds per feature.
//! 3. **Peer groups**: k-means (k by silhouette) puts hosts that behave alike together; a host far
//!    from its own group's centre behaves unlike its peers.
//! 4. **Reasons**: the features most above the client's typical host, in plain words.
//! 5. Stored in `ml_host_scores` (30 days); a host that is anomalous or a peer outlier *and* has a
//!    reason becomes an NDR detection (one per host per day, `ml-<ip>-<day>`).
//!
//! `GET /api/ml/hosts`: the latest run's hosts (most anomalous first) and its peer groups.

pub use provigil_common::ml as algo;
pub mod custom;

use std::sync::Arc;

use axum::{extract::State, Json};
use chrono::Utc;
use clickhouse::Row;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::{extract_claims, AppState};
use crate::detection::multiflow::{is_private, sensor_for};
use crate::leader::LeaderElection;
use crate::storage::clickhouse::{sql_escape_pub as esc, tenant_db_pub as db_for, NdrHit};
use crate::storage::ClickhouseStorage;

/// Fewer hosts than this: no population to compare with, nothing is scored.
const MIN_HOSTS: usize = 20;
/// Isolation-forest score from which a host is anomalous (0.5 = ordinary).
const ANOMALY: f64 = 0.62;
/// A feature this many robust standard deviations above the typical host is a reason.
const REASON_Z: f64 = 3.0;
const SEED: u64 = 0x5eed_0f_ab;

/// What each feature means, in the order of `Features`. Ratios are 0..1, the rest counts.
const NAMES: [&str; 12] = [
    "connections", "bytes_out", "bytes_in", "destinations", "dst_ports", "external_destinations",
    "failed_share", "night_share", "dns_lookups", "nxdomain_share", "app_protocols", "admin_sessions",
];
const RATIO: [bool; 12] = [false, false, false, false, false, false, true, true, false, true, false, false];

pub type Features = [f64; 12];

pub struct HostResult {
    pub anomaly: f64,
    pub group: usize,
    pub distance: f64,
    pub peer_outlier: bool,
    /// hosts flagged in the same way share a group (DBSCAN over the flagged hosts); −1 = alone
    pub anomaly_group: i32,
    pub reasons: Vec<String>,
    pub alert: bool,
}

fn bytes(v: f64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = v;
    let mut u = 0;
    while v >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{v:.0} B") } else { format!("{v:.1} {}", units[u]) }
}

/// A feature's value in words ("sent 4.1 GB", "62% of connections failed").
fn words(i: usize, v: f64) -> String {
    let pct = |v: f64| format!("{:.0}%", v * 100.0);
    let n = v.round() as u64;
    match i {
        0 => format!("{n} connections"),
        1 => format!("sent {}", bytes(v)),
        2 => format!("received {}", bytes(v)),
        3 => format!("talked to {n} hosts"),
        4 => format!("used {n} destination ports"),
        5 => format!("contacted {n} external addresses"),
        6 => format!("{} of its connections failed or were refused", pct(v)),
        7 => format!("{} of its activity was between 23:00 and 05:00 UTC", pct(v)),
        8 => format!("{n} DNS lookups"),
        9 => format!("{} of its DNS lookups were for names that do not exist", pct(v)),
        10 => format!("{n} different application protocols"),
        _ => format!("{n} remote-admin / Windows sessions (RDP, SSH, SMB, RPC, Kerberos, NTLM)"),
    }
}

/// The model's view of a host: counts on a log scale (a host with 10× the traffic is "one step"
/// further, not ten), ratios as they are.
fn transform(f: &Features) -> Vec<f64> {
    f.iter().zip(RATIO).map(|(v, ratio)| if ratio { *v } else { v.ln_1p() }).collect()
}

/// Scores every host of one client. Empty when there are too few hosts to compare.
pub fn analyze(hosts: &[Features]) -> Vec<HostResult> {
    if hosts.len() < MIN_HOSTS {
        return Vec::new();
    }
    let rows: Vec<Vec<f64>> = hosts.iter().map(transform).collect();
    // spread floors: half a log step for counts (×1.65), 10 points for shares
    let floor: Vec<f64> = RATIO.iter().map(|r| if *r { 0.1 } else { 0.5 }).collect();
    let (z, _) = algo::robust_scale(&rows, &floor);
    let typical: Vec<f64> = (0..12).map(|d| algo::median(&hosts.iter().map(|h| h[d]).collect::<Vec<_>>())).collect();
    let forest = algo::IsolationForest::fit(&z, 100, 256, SEED);
    let (centroids, groups) = algo::best_kmeans(&z, 8, 2000, SEED);
    let dist: Vec<f64> = z.iter().zip(&groups).map(|(p, g)| p.iter().zip(&centroids[*g]).map(|(a, b)| (a - b) * (a - b)).sum::<f64>().sqrt()).collect();
    // per group: size and the 95th percentile of its members' distances
    let q95: Vec<(usize, f64)> = (0..centroids.len())
        .map(|g| {
            let mut d: Vec<f64> = dist.iter().zip(&groups).filter(|(_, x)| **x == g).map(|(d, _)| *d).collect();
            d.sort_by(|a, b| a.total_cmp(b));
            let q = d.get(((d.len() as f64 * 0.95) as usize).min(d.len().saturating_sub(1))).copied().unwrap_or(0.0);
            (d.len(), q)
        })
        .collect();
    let mut out: Vec<HostResult> = hosts
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let anomaly = forest.score(&z[i]);
            let (size, q) = q95[groups[i]];
            let peer_outlier = size >= 5 && dist[i] > (1.5 * q).max(3.0);
            let mut high: Vec<(usize, f64)> = z[i].iter().copied().enumerate().filter(|(_, v)| *v >= REASON_Z).collect();
            high.sort_by(|a, b| b.1.total_cmp(&a.1));
            let mut reasons: Vec<String> = high
                .iter()
                .take(3)
                .map(|(d, _)| format!("{} (a typical host here: {})", words(*d, h[*d]), words(*d, typical[*d])))
                .collect();
            if peer_outlier && !reasons.is_empty() {
                reasons.push(format!("behaves unlike the {} hosts of its peer group", size - 1));
            }
            let alert = (anomaly >= ANOMALY || peer_outlier) && !reasons.is_empty();
            HostResult { anomaly, group: groups[i], distance: dist[i], peer_outlier, anomaly_group: -1, reasons, alert }
        })
        .collect();
    // the flagged hosts that are anomalous in the same way are likely one incident (one source,
    // one campaign): DBSCAN over their z-scores, 2 hosts or more within 3 standard deviations
    let flagged: Vec<usize> = (0..out.len()).filter(|&i| out[i].alert).collect();
    let labels = algo::dbscan(&flagged.iter().map(|&i| z[i].clone()).collect::<Vec<_>>(), 3.0, 2);
    for (&i, &l) in flagged.iter().zip(&labels) {
        out[i].anomaly_group = l;
        if l >= 0 {
            let n = labels.iter().filter(|x| **x == l).count() - 1;
            out[i].reasons.push(format!("anomalous in the same way as {n} other host(s) this hour: possibly one incident"));
        }
    }
    out
}

#[derive(Row, Deserialize)]
struct FeatureRow {
    src_ip: String,
    conns: u64,
    bytes_out: u64,
    bytes_in: u64,
    dsts: u64,
    ports: u64,
    ext_dsts: u64,
    failed: u64,
    night: u64,
    events: u64,
    dns: u64,
    nxdomain: u64,
    services: u64,
    admin: u64,
}

#[derive(Row, Serialize, Deserialize)]
struct ScoreRow {
    tenant_id: String,
    src_ip: String,
    run_ts: u32,
    anomaly: f32,
    peer_group: u16,
    peer_distance: f32,
    peer_outlier: u8,
    anomaly_group: i16,
    features: String,
    reasons: Vec<String>,
}

async fn features(ch: &ClickhouseStorage, tenant: &str) -> anyhow::Result<Vec<FeatureRow>> {
    let q = format!(
        "SELECT src_ip, \
           countIf(event_type = 'conn') AS conns, \
           sumIf(JSONExtractUInt(raw, 'orig_bytes'), event_type = 'conn') AS bytes_out, \
           sumIf(JSONExtractUInt(raw, 'resp_bytes'), event_type = 'conn') AS bytes_in, \
           uniqIf(dst_ip, event_type = 'conn') AS dsts, \
           uniqIf(dst_port, event_type = 'conn') AS ports, \
           uniqIf(dst_ip, event_type = 'conn' AND dst_ip != '' AND NOT {dst_private}) AS ext_dsts, \
           countIf(event_type = 'conn' AND JSONExtractString(raw, 'conn_state') IN ('S0', 'REJ', 'RSTOS0', 'RSTRH', 'SH', 'SHR', 'OTH')) AS failed, \
           countIf(toHour(timestamp) >= 23 OR toHour(timestamp) < 5) AS night, \
           count() AS events, \
           countIf(event_type = 'dns') AS dns, \
           countIf(event_type = 'dns' AND JSONExtractString(raw, 'rcode_name') = 'NXDOMAIN') AS nxdomain, \
           uniqIf(JSONExtractString(raw, 'service'), event_type = 'conn' AND JSONExtractString(raw, 'service') != '') AS services, \
           countIf(event_type IN ('rdp', 'ssh', 'smb_files', 'smb_mapping', 'dce_rpc', 'kerberos', 'ntlm')) AS admin \
         FROM {db}.ndr_events \
         WHERE source = 'agent-z' AND tenant_id = '{t}' AND timestamp >= now() - INTERVAL 24 HOUR \
           AND src_ip != '' AND {src_private} \
         GROUP BY src_ip HAVING conns >= 10 \
         ORDER BY events DESC LIMIT 20000",
        db = db_for(tenant),
        t = esc(tenant),
        dst_private = is_private("dst_ip"),
        src_private = is_private("src_ip"),
    );
    Ok(ch.client.query(&q).fetch_all::<FeatureRow>().await?)
}

fn vector(r: &FeatureRow) -> Features {
    let share = |a: u64, b: u64| if b == 0 { 0.0 } else { a as f64 / b as f64 };
    [
        r.conns as f64, r.bytes_out as f64, r.bytes_in as f64, r.dsts as f64, r.ports as f64, r.ext_dsts as f64,
        share(r.failed, r.conns), share(r.night, r.events), r.dns as f64, share(r.nxdomain, r.dns),
        r.services as f64, r.admin as f64,
    ]
}

/// One client's hourly run.
async fn run_tenant(ch: &ClickhouseStorage, tenant: &str) -> anyhow::Result<usize> {
    let rows = features(ch, tenant).await?;
    let vectors: Vec<Features> = rows.iter().map(vector).collect();
    let results = tokio::task::spawn_blocking({
        let v = vectors.clone();
        move || analyze(&v)
    })
    .await?;
    if results.is_empty() {
        return Ok(0);
    }
    let now = Utc::now();
    let run_ts = now.timestamp() as u32;
    let db = db_for(tenant);
    let mut insert = ch.client.insert(&format!("{db}.ml_host_scores"))?;
    for ((r, v), res) in rows.iter().zip(&vectors).zip(&results) {
        let features: serde_json::Map<String, Value> = NAMES.iter().zip(v).map(|(n, x)| (n.to_string(), json!(x))).collect();
        insert
            .write(&ScoreRow {
                tenant_id: tenant.to_string(),
                src_ip: r.src_ip.clone(),
                run_ts,
                anomaly: res.anomaly as f32,
                peer_group: res.group as u16,
                peer_distance: res.distance as f32,
                peer_outlier: res.peer_outlier as u8,
                anomaly_group: res.anomaly_group as i16,
                features: Value::Object(features).to_string(),
                reasons: res.reasons.clone(),
            })
            .await?;
    }
    insert.end().await?;

    let day = now.format("%Y%m%d");
    let mut alerts = 0;
    for (r, res) in rows.iter().zip(&results).filter(|(_, res)| res.alert) {
        let score = (50.0 + (res.anomaly - 0.5) * 150.0 + if res.peer_outlier { 5.0 } else { 0.0 }).clamp(50.0, 85.0) as f32;
        let mut tags = vec!["ml_anomaly".to_string()];
        if res.peer_outlier {
            tags.push("ml_peer_outlier".to_string());
        }
        let mut reasons = vec![format!(
            "Machine learning: this host's last 24 hours stand out among the client's {} hosts (isolation forest score {:.2}, 0.5 is ordinary).",
            rows.len(),
            res.anomaly
        )];
        reasons.extend(res.reasons.iter().cloned());
        let hit = NdrHit {
            timestamp: run_ts,
            community_id: format!("ml-{}-{day}", r.src_ip),
            src_ip: r.src_ip.clone(),
            dst_ip: String::new(),
            score,
            severity: if score >= 70.0 { "high" } else { "medium" }.to_string(),
            tags,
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
            updated_at: run_ts,
            sensor_id: sensor_for(ch, &db, tenant, &r.src_ip).await,
            reasons,
        };
        // the same host on the same day replaces its detection (key: tenant + community id)
        if let Err(e) = ch.insert_hit_for_tenant(hit, tenant).await {
            tracing::warn!("ml: detection for {} [{}]: {}", r.src_ip, tenant, e);
        } else {
            alerts += 1;
        }
    }
    Ok(alerts)
}

// ── Supervised: is a detection real? ─────────────────────────────────────────────────────────

/// What the model knows about a detection, all known when it is raised.
pub const HIT_FEATURES: [&str; 9] = [
    "score", "threat_intel", "sigma_rules", "tags", "suricata_rule", "corroborated", "external_destination", "night", "behavioural",
];
/// Fewer verdicts (or fewer than MIN_CLASS of either kind) than this: no model yet.
const MIN_LABELS: usize = 20;
const MIN_CLASS: usize = 5;

#[derive(Row, Deserialize)]
struct HitRow {
    community_id: String,
    score: f32,
    threat_intel: u8,
    sigma_rules: u64,
    tags: u64,
    suricata_rule: u8,
    corroborated: u8,
    external_destination: u8,
    night: u8,
    behavioural: u8,
    /// 1 true positive, 0 false positive (training rows); 2 not judged (rows to predict)
    label: u8,
}

fn hit_vector(r: &HitRow) -> Vec<f64> {
    vec![
        r.score as f64 / 100.0, r.threat_intel as f64, (r.sigma_rules as f64).ln_1p(), (r.tags as f64).ln_1p(),
        r.suricata_rule as f64, r.corroborated as f64, r.external_destination as f64, r.night as f64, r.behavioural as f64,
    ]
}

/// The client's judged detections (from closed cases) and its unjudged ones of the last 24 hours.
async fn hit_rows(ch: &ClickhouseStorage, tenant: &str) -> anyhow::Result<Vec<HitRow>> {
    let db = db_for(tenant);
    let t = esc(tenant);
    let q = format!(
        "SELECT h.community_id AS community_id, h.score AS score, h.threat_intel AS threat_intel, \
           length(h.sigma_hits) AS sigma_rules, length(h.tags) AS tags, \
           toUInt8(h.agent_s_rule_id != '') AS suricata_rule, toUInt8(h.corroborated_at > toDateTime(0)) AS corroborated, \
           toUInt8(h.dst_ip != '' AND NOT {dst_private}) AS external_destination, \
           toUInt8(toHour(h.timestamp) >= 23 OR toHour(h.timestamp) < 5) AS night, \
           toUInt8(h.correlation_status IN ('ml', 'multiflow')) AS behavioural, \
           multiIf(o.outcome = 'true_positive', 1, o.outcome = 'false_positive', 0, 2) AS label \
         FROM (SELECT * FROM {db}.ndr_hits FINAL WHERE tenant_id = '{t}') AS h \
         LEFT JOIN (SELECT community_id, argMax(outcome, recorded_at) AS outcome FROM {db}.incident_outcomes \
                    WHERE tenant_id = '{t}' GROUP BY community_id) AS o ON o.community_id = h.community_id \
         WHERE o.outcome IN ('true_positive', 'false_positive') \
            OR (o.outcome = '' AND h.timestamp >= now() - INTERVAL 24 HOUR) \
         LIMIT 50000",
        dst_private = is_private("h.dst_ip"),
    );
    Ok(ch.client.query(&q).fetch_all::<HitRow>().await?)
}

pub struct Trained {
    pub model: algo::Logistic,
    pub examples: usize,
    pub positives: usize,
    /// share of verdicts the model gets right when it has not seen them (5-fold cross-validation)
    pub cv_accuracy: f64,
}

/// Trains on (features, 1 real / 0 false positive); None while there are too few verdicts.
pub fn train(x: &[Vec<f64>], y: &[f64]) -> Option<Trained> {
    let positives = y.iter().filter(|v| **v == 1.0).count();
    if x.len() < MIN_LABELS || positives < MIN_CLASS || x.len() - positives < MIN_CLASS {
        return None;
    }
    let fit = |xs: &[Vec<f64>], ys: &[f64]| algo::Logistic::fit(xs, ys, 0.01, 300);
    let folds = 5;
    let right: usize = (0..folds)
        .map(|f| {
            let (mut tx, mut ty, mut vx, mut vy) = (vec![], vec![], vec![], vec![]);
            for (i, (r, t)) in x.iter().zip(y).enumerate() {
                if i % folds == f { vx.push(r.clone()); vy.push(*t) } else { tx.push(r.clone()); ty.push(*t) }
            }
            let m = fit(&tx, &ty);
            vx.iter().zip(&vy).filter(|(r, t)| (m.predict(r) >= 0.5) == (**t == 1.0)).count()
        })
        .sum();
    Some(Trained { model: fit(x, y), examples: x.len(), positives, cv_accuracy: right as f64 / x.len() as f64 })
}

#[derive(Row, Serialize, Deserialize)]
struct ModelRow {
    tenant_id: String,
    model: String,
    trained_at: u32,
    examples: u32,
    positives: u32,
    cv_accuracy: f32,
    weights: String,
}

#[derive(Row, Serialize, Deserialize)]
struct PredictionRow {
    tenant_id: String,
    community_id: String,
    probability: f32,
    model_ts: u32,
}

/// Trains the client's model on its verdicts and predicts its unjudged detections of the last day.
/// shortcut: predictions are shown on the ML page only; feed them into triage ordering once
/// clients have enough verdicts for the model to be trusted.
async fn run_supervised(ch: &ClickhouseStorage, tenant: &str) -> anyhow::Result<usize> {
    let rows = hit_rows(ch, tenant).await?;
    let (judged, open): (Vec<&HitRow>, Vec<&HitRow>) = rows.iter().partition(|r| r.label < 2);
    let x: Vec<Vec<f64>> = judged.iter().map(|r| hit_vector(r)).collect();
    let y: Vec<f64> = judged.iter().map(|r| r.label as f64).collect();
    let Some(trained) = tokio::task::spawn_blocking(move || train(&x, &y)).await? else {
        return Ok(0);
    };
    let now = Utc::now().timestamp() as u32;
    let db = db_for(tenant);
    let weights: serde_json::Map<String, Value> = HIT_FEATURES.iter().zip(trained.model.weights()).map(|(n, w)| (n.to_string(), json!(w))).collect();
    let mut ins = ch.client.insert(&format!("{db}.ml_models"))?;
    ins.write(&ModelRow {
        tenant_id: tenant.to_string(),
        model: "detection_is_real".to_string(),
        trained_at: now,
        examples: trained.examples as u32,
        positives: trained.positives as u32,
        cv_accuracy: trained.cv_accuracy as f32,
        weights: Value::Object(weights).to_string(),
    })
    .await?;
    ins.end().await?;
    if open.is_empty() {
        return Ok(0);
    }
    let mut ins = ch.client.insert(&format!("{db}.ml_hit_predictions"))?;
    for r in &open {
        ins.write(&PredictionRow {
            tenant_id: tenant.to_string(),
            community_id: r.community_id.clone(),
            probability: trained.model.predict(&hit_vector(r)) as f32,
            model_ts: now,
        })
        .await?;
    }
    ins.end().await?;
    Ok(open.len())
}

/// Every hour on the elected leader, each client in turn.
pub fn spawn(ch: Arc<ClickhouseStorage>, election: Arc<LeaderElection>) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        loop {
            if election.is_leader() {
                match ch.get_all_tenants().await {
                    Ok(tenants) => {
                        for t in tenants {
                            match run_tenant(&ch, &t).await {
                                Ok(n) if n > 0 => tracing::info!("ml: {} detection(s) for {}", n, t),
                                Ok(_) => {}
                                Err(e) => tracing::warn!("ml: run for {}: {}", t, e),
                            }
                            match custom::run_tenant(&ch, &t).await {
                                Ok(n) if n > 0 => tracing::info!("ml: {} detection(s) from custom models for {}", n, t),
                                Ok(_) => {}
                                Err(e) => tracing::warn!("ml: custom models for {}: {}", t, e),
                            }
                            match run_supervised(&ch, &t).await {
                                Ok(n) if n > 0 => tracing::info!("ml: {} detection(s) predicted for {}", n, t),
                                Ok(_) => {}
                                Err(e) => tracing::warn!("ml: supervised model for {}: {}", t, e),
                            }
                        }
                    }
                    Err(e) => tracing::warn!("ml: tenants: {}", e),
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
}

/// `GET /api/ml/hosts`: the latest run's hosts, most anomalous first (at most 500), and its peer
/// groups with their size and typical behaviour (the median of each feature).
pub async fn get_hosts(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Json<Value> {
    let Some(claims) = extract_claims(&headers) else {
        return Json(json!({ "status": "error", "message": "Unauthorized" }));
    };
    let t = esc(&claims.tenant_id);
    let db = db_for(&claims.tenant_id);
    let q = format!(
        "SELECT tenant_id, src_ip, run_ts, anomaly, peer_group, peer_distance, peer_outlier, anomaly_group, features, reasons \
         FROM {db}.ml_host_scores \
         WHERE tenant_id = '{t}' AND run_ts = (SELECT max(run_ts) FROM {db}.ml_host_scores WHERE tenant_id = '{t}') \
         ORDER BY anomaly DESC"
    );
    let rows = match state.ch_storage.client.query(&q).fetch_all::<ScoreRow>().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("ml hosts query: {}", e);
            return Json(json!({ "status": "error", "message": "Machine learning results are not available" }));
        }
    };
    let feats: Vec<Value> = rows.iter().map(|r| serde_json::from_str(&r.features).unwrap_or_default()).collect();
    let mut groups: Vec<u16> = rows.iter().map(|r| r.peer_group).collect();
    groups.sort_unstable();
    groups.dedup();
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| {
            let members: Vec<&Value> = rows.iter().zip(&feats).filter(|(r, _)| r.peer_group == *g).map(|(_, f)| f).collect();
            let typical: serde_json::Map<String, Value> = NAMES
                .iter()
                .map(|n| (n.to_string(), json!(algo::median(&members.iter().map(|f| f[*n].as_f64().unwrap_or(0.0)).collect::<Vec<_>>()))))
                .collect();
            json!({ "group": g, "hosts": members.len(), "typical": typical })
        })
        .collect();
    let hosts: Vec<Value> = rows
        .iter()
        .zip(feats)
        .take(500)
        .map(|(r, f)| {
            json!({
                "src_ip": r.src_ip, "anomaly": r.anomaly, "peer_group": r.peer_group,
                "peer_distance": r.peer_distance, "peer_outlier": r.peer_outlier == 1, "anomaly_group": r.anomaly_group,
                "features": f, "reasons": r.reasons,
            })
        })
        .collect();
    Json(json!({
        "status": "ok",
        "run_ts": rows.first().map(|r| r.run_ts).unwrap_or(0),
        "scored": rows.len(),
        "anomaly_threshold": ANOMALY,
        "hosts": hosts,
        "groups": groups,
    }))
}

/// `GET /api/ml/model`: the client's newest supervised model (or why there is none yet) and its
/// predictions for open detections, most likely real first (at most 200).
pub async fn get_model(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Json<Value> {
    let Some(claims) = extract_claims(&headers) else {
        return Json(json!({ "status": "error", "message": "Unauthorized" }));
    };
    let t = esc(&claims.tenant_id);
    let db = db_for(&claims.tenant_id);
    let q = format!(
        "SELECT tenant_id, model, toUInt32(trained_at), examples, positives, cv_accuracy, weights FROM {db}.ml_models \
         WHERE tenant_id = '{t}' ORDER BY trained_at DESC LIMIT 1"
    );
    let model = match state.ch_storage.client.query(&q).fetch_optional::<ModelRow>().await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("ml model query: {}", e);
            return Json(json!({ "status": "error", "message": "Machine learning results are not available" }));
        }
    };
    let Some(m) = model else {
        return Json(json!({
            "status": "ok", "model": null,
            "needs": format!("{MIN_LABELS} closed cases with a verdict, at least {MIN_CLASS} true and {MIN_CLASS} false positives"),
        }));
    };
    let q = format!(
        "SELECT p.community_id, p.probability, h.src_ip, h.dst_ip, h.score, h.severity, toUInt32(h.timestamp) \
         FROM (SELECT community_id, argMax(probability, model_ts) AS probability FROM {db}.ml_hit_predictions \
               WHERE tenant_id = '{t}' AND model_ts = toDateTime({ts}) GROUP BY community_id) AS p \
         INNER JOIN (SELECT community_id, src_ip, dst_ip, score, severity, timestamp FROM {db}.ndr_hits FINAL WHERE tenant_id = '{t}') AS h \
           ON h.community_id = p.community_id \
         ORDER BY p.probability DESC LIMIT 200",
        ts = m.trained_at,
    );
    let preds = state
        .ch_storage
        .client
        .query(&q)
        .fetch_all::<(String, f32, String, String, f32, String, u32)>()
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("ml predictions query: {}", e);
            vec![]
        });
    Json(json!({
        "status": "ok",
        "model": {
            "name": m.model, "trained_at": m.trained_at, "examples": m.examples, "positives": m.positives,
            "cv_accuracy": m.cv_accuracy, "weights": serde_json::from_str::<Value>(&m.weights).unwrap_or_default(),
        },
        "predictions": preds.iter().map(|(c, p, s, d, sc, sev, ts)| json!({
            "community_id": c, "probability": p, "src_ip": s, "dst_ip": d, "score": sc, "severity": sev, "timestamp": ts,
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` office PCs with ordinary, slightly varied traffic.
    fn office(n: usize) -> Vec<Features> {
        (0..n)
            .map(|i| {
                let k = 1.0 + (i % 7) as f64 * 0.1;
                [400.0 * k, 3e6 * k, 2e7 * k, 25.0 * k, 6.0, 15.0 * k, 0.02, 0.01, 300.0 * k, 0.01, 4.0, 2.0]
            })
            .collect()
    }

    #[test]
    fn an_exfiltrating_host_is_flagged_with_its_reason() {
        let mut hosts = office(60);
        hosts.push([500.0, 9e9, 2e7, 30.0, 6.0, 300.0, 0.02, 0.6, 300.0, 0.01, 4.0, 2.0]);
        let r = analyze(&hosts);
        let bad = &r[60];
        assert!(bad.alert && bad.anomaly >= ANOMALY, "score {}", bad.anomaly);
        assert!(bad.reasons.iter().any(|s| s.starts_with("sent 8.4 GB")), "{:?}", bad.reasons);
        assert!(bad.reasons.iter().any(|s| s.contains("external addresses")), "{:?}", bad.reasons);
        assert!(r[..60].iter().all(|h| !h.alert), "ordinary PCs stay quiet");
    }

    #[test]
    fn too_few_hosts_score_nothing() {
        assert!(analyze(&office(MIN_HOSTS - 1)).is_empty());
        assert_eq!(analyze(&office(MIN_HOSTS)).len(), MIN_HOSTS);
    }

    #[test]
    fn alike_flagged_hosts_share_an_anomaly_group() {
        let mut hosts = office(60);
        hosts.push([500.0, 9e9, 2e7, 30.0, 6.0, 300.0, 0.02, 0.6, 300.0, 0.01, 4.0, 2.0]);
        hosts.push([520.0, 8.5e9, 2.1e7, 31.0, 6.0, 290.0, 0.02, 0.62, 310.0, 0.01, 4.0, 2.0]);
        let r = analyze(&hosts);
        assert!(r[60].alert && r[61].alert);
        assert!(r[60].anomaly_group >= 0 && r[60].anomaly_group == r[61].anomaly_group);
        assert!(r[61].reasons.iter().any(|s| s.contains("same way as 1 other host")), "{:?}", r[61].reasons);
    }

    #[test]
    fn the_model_needs_enough_verdicts_and_learns_from_them() {
        // real detections carry threat intel, false ones do not
        let row = |real: bool, i: usize| vec![0.5 + (i % 3) as f64 * 0.05, real as u8 as f64, 0.0, 0.7, 0.0, 0.0, 1.0, 0.0, 0.0];
        let x: Vec<Vec<f64>> = (0..40).map(|i| row(i % 2 == 0, i)).collect();
        let y: Vec<f64> = (0..40).map(|i| if i % 2 == 0 { 1.0 } else { 0.0 }).collect();
        assert!(train(&x[..19], &y[..19]).is_none(), "too few verdicts");
        let t = train(&x, &y).expect("a model");
        assert!(t.cv_accuracy >= 0.95, "{}", t.cv_accuracy);
        assert!(t.model.predict(&row(true, 0)) > 0.8 && t.model.predict(&row(false, 0)) < 0.2);
    }

    #[test]
    fn plain_words() {
        assert_eq!(words(1, 4.4e9), "sent 4.1 GB");
        assert_eq!(words(6, 0.62), "62% of its connections failed or were refused");
        assert_eq!(bytes(512.0), "512 B");
    }
}
