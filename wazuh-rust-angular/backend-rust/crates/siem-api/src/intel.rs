//! Threat intel, from provigil-common's collector: the public feeds (CISA KEV, Emerging Threats, Feodo,
//! SSLBL, URLhaus, ThreatFox, MalwareBazaar, Spamhaus DROP/EDROP; AbuseIPDB and OTX when
//! `ABUSEIPDB_API_KEY` / `OTX_API_KEY` are set) into `ndr.threat_intel`, the one table the SIEM and the
//! NDR engine read, and an in-memory index of it (source and description per IOC).
//!
//! Used by SOAR (`is_malicious`, so the decision engine's `intel.malicious`),
//! the Threat Intel page and the investigation. API: `/api/v1/siem/intel/*`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use provigil_common::sync_status::SyncStatus;
use provigil_common::threat_intel::{collector, intel::{is_shared_hosting, never_an_indicator}};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

/// One feed entry an indicator matched.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Hit {
    pub source: String,
    pub kind: String,
    pub attack_type: String,
    pub severity: String,
    pub description: String,
}

#[derive(Default)]
struct Index {
    /// lower-case IOC value -> entries
    exact: HashMap<String, Vec<Hit>>,
    /// listed ranges (Spamhaus) from the table
    ranges: Vec<(String, Hit)>,
    /// indicators per kind ("ip", "domain", ...)
    kinds: HashMap<String, usize>,
    loaded_at: u64,
}

fn index() -> &'static RwLock<Index> {
    static I: OnceLock<RwLock<Index>> = OnceLock::new();
    I.get_or_init(|| RwLock::new(Index::default()))
}

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// The address an IP indicator is about ("1.2.3.4:443" -> "1.2.3.4").
fn ip_of(v: &str) -> Option<IpAddr> {
    let v = v.trim();
    v.parse().ok().or_else(|| v.rsplit_once(':').and_then(|(h, p)| p.parse::<u16>().ok().and(h.trim_matches(['[', ']']).parse().ok())))
}

fn build(rows: Vec<(String, String, String, String, String, String)>) -> Index {
    let mut ix = Index { loaded_at: now(), ..Default::default() };
    for (source, attack_type, severity, kind, value, description) in rows {
        // Emerging Threats gives attack categories, not indicators
        if value.trim().is_empty() {
            continue;
        }
        let hit = Hit { source, kind: kind.clone(), attack_type, severity, description };
        if kind == "cidr" {
            if !ix.ranges.iter().any(|(r, h)| *r == value && h.source == hit.source) {
                ix.ranges.push((value, hit));
            }
            continue;
        }
        // a feed's mistakes: public resolvers, private addresses, a whole file-sharing platform
        if ip_of(&value).is_some_and(never_an_indicator) || (kind == "domain" && is_shared_hosting(&value)) {
            continue;
        }
        let key = match kind.as_str() {
            "ip" | "ip:port" => ip_of(&value).map(|a| a.to_string()).unwrap_or_else(|| value.to_lowercase()),
            _ => value.trim().to_lowercase(),
        };
        let list = ix.exact.entry(key).or_default();
        if list.is_empty() {
            *ix.kinds.entry(if kind == "ip:port" { "ip".into() } else { kind }).or_default() += 1;
        }
        if !list.iter().any(|h| h.source == hit.source) {
            list.push(hit);
        }
    }
    ix.kinds.insert("cidr".into(), ix.ranges.len());
    ix
}

async fn reload(state: &AppState) -> Result<usize, String> {
    let rows = state
        .db
        .tenant_client(crate::tenancy::DEFAULT_TENANT)
        .query("SELECT source, attack_type, severity, ioc_type, ioc_value, description FROM ndr.threat_intel WHERE expires_at > now()")
        .fetch_all::<(String, String, String, String, String, String)>()
        .await
        .map_err(|e| e.to_string())?;
    // the platform's indicator lists (the lookup of /api/v1/threat-intel) hold these two feeds
    for (source, _, _, kind, value, description) in &rows {
        match (source.as_str(), kind.as_str()) {
            ("feodo", "ip") => drop(state.threat_intel.insert_entry(siem_cdb::IP_LIST, value, description)),
            ("urlhaus", "domain") => drop(state.threat_intel.insert_entry(siem_cdb::DOMAIN_LIST, value, description)),
            _ => {}
        }
    }
    let ix = build(rows);
    let n = ix.exact.len() + ix.ranges.len();
    if let Err(e) = publish_bad_sites(&bad_sites_file(&ix)) {
        tracing::warn!("known bad websites not published for the agents: {e}");
    }
    *index().write().unwrap() = ix;
    Ok(n)
}

/// What the feeds say about one indicator (IP, hash, domain, URL or CVE).
pub fn lookup(value: &str) -> Vec<Hit> {
    lookup_in(&index().read().unwrap(), value)
}

/// The feeds and the tenant's own watchlist.
pub fn lookup_for(tenant: &str, value: &str) -> Vec<Hit> {
    let mut hits = lookup(value);
    hits.extend(watch_hits(tenant, value));
    hits
}

fn lookup_in(ix: &Index, value: &str) -> Vec<Hit> {
    let v = value.trim();
    if v.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    match ip_of(v) {
        Some(ip) => {
            hits.extend(ix.exact.get(&ip.to_string()).cloned().unwrap_or_default());
            hits.extend(ix.ranges.iter().filter(|(r, _)| crate::decisions::in_range(ip, r)).map(|(r, h)| Hit { description: format!("{} (listed range {r})", h.description), ..h.clone() }));
        }
        None => {
            let key = v.to_lowercase();
            hits.extend(ix.exact.get(&key).cloned().unwrap_or_default());
            // a subdomain of a listed domain is listed too
            let mut parent = key.as_str();
            while hits.is_empty() {
                let Some((_, p)) = parent.split_once('.').filter(|(_, p)| p.contains('.')) else { break };
                parent = p;
                hits.extend(ix.exact.get(parent).into_iter().flatten().filter(|h| h.kind == "domain").cloned());
            }
        }
    }
    hits
}

/// The listed bad website a looked-up name falls under (itself, or a domain above it), with the feed.
pub fn bad_site(name: &str) -> Option<(String, String)> {
    bad_site_in(&index().read().unwrap(), name)
}

#[cfg(test)]
pub fn set_for_test(domains: &[(&str, &str)]) {
    *index().write().unwrap() = build(domains.iter().map(|(s, d)| (s.to_string(), "malware".into(), "HIGH".into(), "domain".into(), d.to_string(), String::new())).collect());
}

fn bad_site_in(ix: &Index, name: &str) -> Option<(String, String)> {
    let n = name.trim().trim_end_matches('.').to_lowercase();
    let mut at = n.as_str();
    while at.contains('.') {
        if let Some(h) = ix.exact.get(at).into_iter().flatten().find(|h| h.kind == "domain") {
            return Some((at.to_string(), h.source.clone()));
        }
        at = at.split_once('.')?.1;
    }
    None
}

/// The listed bad websites as the agents' file: one name per line, sorted.
fn bad_sites_file(ix: &Index) -> String {
    let mut l: Vec<&str> = ix
        .exact
        .iter()
        .filter(|(k, h)| k.contains('.') && k.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) && h.iter().any(|h| h.kind == "domain"))
        .map(|(k, _)| k.as_str())
        .collect();
    l.sort_unstable();
    l.join("\n")
}

/// Written where the gateway gives it to the agents, only when it changed.
fn publish_bad_sites(text: &str) -> std::io::Result<()> {
    let f = crate::provigil_manager::home().join("etc").join("shared").join("default").join(provigil_agent_server::published::BAD_SITES_FILE);
    if std::fs::read_to_string(&f).ok().as_deref() == Some(text) {
        return Ok(());
    }
    let tmp = f.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, f)
}

/// Every listed IP address with the feed that lists it.
pub fn listed_ips() -> Vec<(IpAddr, String)> {
    index().read().unwrap().exact.iter().filter_map(|(k, h)| Some((k.parse().ok()?, h[0].source.clone()))).collect()
}

/// Every listed address range ("1.2.3.0/24") with its feed.
pub fn listed_ranges() -> Vec<(String, String)> {
    index().read().unwrap().ranges.iter().map(|(r, h)| (r.clone(), h.source.clone())).collect()
}

/// The indicators in a ProVigil alert: public source/destination IPs, file hashes, URL hosts.
pub fn indicators(alert: &Value) -> Vec<String> {
    let s = |v: &Value| v.as_str().map(str::trim).filter(|x| !x.is_empty()).map(String::from);
    let mut out = Vec::new();
    for v in [&alert["data"]["srcip"], &alert["data"]["dstip"], &alert["decoded"]["src_ip"], &alert["decoded"]["dst_ip"]] {
        if let Some(ip) = s(v).filter(|x| x.parse::<IpAddr>().is_ok_and(provigil_common::soar::is_public)) {
            out.push(ip);
        }
    }
    for v in [&alert["syscheck"]["sha256_after"], &alert["syscheck"]["sha1_after"], &alert["syscheck"]["md5_after"], &alert["data"]["virustotal"]["source"]["sha1"], &alert["data"]["virustotal"]["source"]["md5"]] {
        out.extend(s(v).map(|h| h.to_lowercase()));
    }
    if let Some(u) = s(&alert["data"]["url"]) {
        out.push(u.split("://").nth(1).unwrap_or(&u).split(['/', ':', '?']).next().unwrap_or("").to_lowercase());
    }
    out.retain(|x| !x.is_empty());
    out.sort();
    out.dedup();
    out
}

/// The alert's indicators that the feeds or its tenant's watchlist list.
pub fn alert_hits(alert: &Value) -> Vec<(String, Vec<Hit>)> {
    let tenant = alert["data"]["tenant_id"].as_str().unwrap_or(crate::tenancy::DEFAULT_TENANT);
    let ix = index().read().unwrap();
    indicators(alert)
        .into_iter()
        .map(|i| {
            let mut h = lookup_in(&ix, &i);
            h.extend(watch_hits(tenant, &i));
            (i, h)
        })
        .filter(|(_, h)| !h.is_empty())
        .collect()
}

// ───────────────────────── the tenant's watchlist ─────────────────────────

pub const WATCHLIST_DDL: &str = "CREATE TABLE IF NOT EXISTS siem_intel_watchlist (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";

/// An indicator the tenant's analysts listed themselves (closing a case, or on the Threat Intel page).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Watched {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub group: String,
    pub added_by: String,
    pub added_at: u64,
}

fn watchlists() -> &'static RwLock<HashMap<String, Vec<Watched>>> {
    static W: OnceLock<RwLock<HashMap<String, Vec<Watched>>>> = OnceLock::new();
    W.get_or_init(Default::default)
}

/// How an indicator is compared: an IP in canonical form, anything else lower-case.
fn key_of(value: &str) -> String {
    ip_of(value).map(|a| a.to_string()).unwrap_or_else(|| value.trim().to_lowercase())
}

/// The kind of an indicator an analyst typed; None when it is none of them.
fn kind_of(value: &str) -> Option<&'static str> {
    let v = value.trim();
    if v.parse::<IpAddr>().is_ok() {
        return Some("ip");
    }
    if matches!(v.len(), 32 | 40 | 64) && v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some("hash");
    }
    let domain = v.contains('.') && !v.starts_with('.') && !v.ends_with('.') && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    domain.then_some("domain")
}

fn watch_hits(tenant: &str, value: &str) -> Vec<Hit> {
    let k = key_of(value);
    watchlists()
        .read()
        .unwrap()
        .get(&crate::tenancy::normalize_tenant(tenant))
        .map(|l| {
            l.iter()
                .filter(|w| w.value == k)
                .map(|w| Hit {
                    source: "Analyst watchlist".into(),
                    kind: w.kind.clone(),
                    attack_type: if w.group.is_empty() { "watchlist".into() } else { w.group.clone() },
                    severity: "HIGH".into(),
                    description: format!("Listed by {}", w.added_by),
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn load_watchlists(state: &AppState) {
    for t in crate::predictions::tenant_ids(state) {
        let list: Vec<Watched> = state.db.docs(&t, crate::db::DocTable::Watchlist, 100_000).await.unwrap_or_default().iter().filter_map(|d| serde_json::from_str(d).ok()).collect();
        watchlists().write().unwrap().insert(crate::tenancy::normalize_tenant(&t), list);
    }
}

fn bad(code: StatusCode, m: &str) -> Response {
    (code, Json(json!({ "status": "error", "message": m }))).into_response()
}

/// `GET /api/v1/siem/intel/watchlist`
pub async fn watchlist(Extension(ctx): Extension<AuthCtx>) -> Json<Value> {
    let mut l = watchlists().read().unwrap().get(&crate::tenancy::normalize_tenant(&ctx.scope())).cloned().unwrap_or_default();
    l.sort_by(|a, b| b.added_at.cmp(&a.added_at));
    Json(json!({ "status": "ok", "watchlist": l }))
}

#[derive(Deserialize)]
pub struct NewWatched {
    pub value: String,
    #[serde(default)]
    pub group: String,
}

/// `POST /api/v1/siem/intel/watchlist {value, group}`: an IP, file hash or domain.
pub async fn add_watched(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(b): Json<NewWatched>) -> Response {
    let value = b.value.trim();
    let Some(kind) = kind_of(value).filter(|_| value.len() <= 253) else {
        return bad(StatusCode::BAD_REQUEST, "Enter an IP address, a file hash (MD5 / SHA-1 / SHA-256) or a domain");
    };
    let tenant = crate::tenancy::normalize_tenant(&ctx.scope());
    let key = key_of(value);
    if watchlists().read().unwrap().get(&tenant).is_some_and(|l| l.iter().any(|w| w.value == key)) {
        return bad(StatusCode::CONFLICT, &format!("{key} is already on the watchlist"));
    }
    let w = Watched { id: uuid::Uuid::new_v4().to_string(), kind: kind.into(), value: key, group: b.group.trim().chars().take(80).collect(), added_by: ctx.username.clone(), added_at: now() };
    if let Err(e) = state.db.put_doc(&tenant, crate::db::DocTable::Watchlist, &w.id, &serde_json::to_string(&w).unwrap_or_default()).await {
        return bad(StatusCode::SERVICE_UNAVAILABLE, &format!("Could not save: {e}"));
    }
    watchlists().write().unwrap().entry(tenant).or_default().push(w.clone());
    Json(json!({ "status": "ok", "entry": w })).into_response()
}

/// Adds many indicators to a tenant's watchlist (imports: TAXII, STIX, reports); skips what is
/// already listed or not an IP / hash / domain. Returns how many were added.
pub async fn add_many(state: &AppState, tenant: &str, values: &[String], group: &str, added_by: &str) -> Result<usize, String> {
    let tenant = crate::tenancy::normalize_tenant(tenant);
    let mut have: HashSet<String> = watchlists().read().unwrap().get(&tenant).map(|l| l.iter().map(|w| w.value.clone()).collect()).unwrap_or_default();
    let mut added = Vec::new();
    for v in values {
        let v = v.trim();
        let Some(kind) = kind_of(v).filter(|_| v.len() <= 253) else { continue };
        let key = key_of(v);
        if !have.insert(key.clone()) {
            continue;
        }
        added.push(Watched { id: uuid::Uuid::new_v4().to_string(), kind: kind.into(), value: key, group: group.chars().take(80).collect(), added_by: added_by.into(), added_at: now() });
    }
    let docs: Vec<(String, String)> = added.iter().map(|w| (w.id.clone(), serde_json::to_string(w).unwrap_or_default())).collect();
    if !docs.is_empty() {
        state.db.put_docs(&tenant, crate::db::DocTable::Watchlist, &docs).await?;
    }
    let n = added.len();
    watchlists().write().unwrap().entry(tenant).or_default().extend(added);
    Ok(n)
}

/// The tenant's watchlist, oldest first (the TAXII server shares it).
pub fn watched_of(tenant: &str) -> Vec<Watched> {
    let mut l = watchlists().read().unwrap().get(&crate::tenancy::normalize_tenant(tenant)).cloned().unwrap_or_default();
    l.sort_by_key(|w| w.added_at);
    l
}

/// `DELETE /api/v1/siem/intel/watchlist/:id`
pub async fn remove_watched(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    let tenant = crate::tenancy::normalize_tenant(&ctx.scope());
    if !watchlists().read().unwrap().get(&tenant).is_some_and(|l| l.iter().any(|w| w.id == id)) {
        return bad(StatusCode::NOT_FOUND, "Not on the watchlist");
    }
    if let Err(e) = state.db.delete_doc(&tenant, crate::db::DocTable::Watchlist, &id).await {
        return bad(StatusCode::SERVICE_UNAVAILABLE, &format!("Could not remove: {e}"));
    }
    if let Some(l) = watchlists().write().unwrap().get_mut(&tenant) {
        l.retain(|w| w.id != id);
    }
    Json(json!({ "status": "ok" })).into_response()
}

// ───────────────────────── collection ─────────────────────────

/// Every 10 minutes: the feeds that are due (each has its own schedule, kept over restarts), then the
/// index from what is stored, so an expired indicator goes too.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        load_watchlists(&state).await;
        let _ = reload(&state).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        let ch = crate::sigma::common_config().build_client();
        loop {
            if state.db.is_connected() {
                if let Err(e) = collector::adopt_siem_table(&ch).await {
                    tracing::warn!("threat intel: the SIEM's earlier indicators not taken over: {e}");
                }
                if let Err(e) = collector::collect_due(&ch).await {
                    tracing::warn!("threat intel not collected: {e}");
                }
                match reload(&state).await {
                    Ok(n) => tracing::info!("threat intel: {n} indicators indexed"),
                    Err(e) => tracing::warn!("threat intel index not reloaded: {e}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });
}

// ───────────────────────── API ─────────────────────────

/// `GET /api/v1/siem/intel/status`: what the feeds hold, when each was last collected, and its error.
pub async fn status(State(state): State<AppState>) -> Response {
    let counts = state
        .db
        .tenant_client(crate::tenancy::DEFAULT_TENANT)
        .query("SELECT source, if(ioc_type = '', 'attack categories', ioc_type) AS kind, if(kind = 'attack categories', count(), uniqExact(ioc_value)) FROM ndr.threat_intel WHERE expires_at > now() GROUP BY source, kind ORDER BY source, kind")
        .fetch_all::<(String, String, u64)>()
        .await;
    let synced = provigil_common::sync_status::all(&crate::sigma::common_config().build_client()).await;
    let (counts, synced) = match (counts, synced) {
        (Ok(c), Ok(s)) => (c, s),
        (Err(e), _) => return bad(StatusCode::SERVICE_UNAVAILABLE, &format!("Threat intel not read: {e}")),
        (_, Err(e)) => return bad(StatusCode::SERVICE_UNAVAILABLE, &format!("Feed status not read: {e}")),
    };
    let ix = index().read().unwrap();
    Json(json!({
        "status": "ok",
        "feeds": feed_rows(counts, synced),
        "indexed": ix.exact.len() + ix.ranges.len(),
        "indexed_at": ix.loaded_at,
        "totals": ix.kinds,
    }))
    .into_response()
}

/// One row per feed: those with a recorded collection, and any other source in the table.
fn feed_rows(counts: Vec<(String, String, u64)>, synced: Vec<SyncStatus>) -> Vec<Value> {
    let mut rows: Vec<Value> = synced.into_iter().filter(|s| s.source != provigil_common::sigma_sync::STATUS).map(|s| json!({ "source": s.source, "types": {}, "sync": s })).collect();
    for (source, kind, n) in counts {
        match rows.iter_mut().find(|f| f["source"] == source) {
            Some(f) => f["types"][kind] = json!(n),
            None => rows.push(json!({ "source": source, "types": { kind: n } })),
        }
    }
    rows
}

#[derive(Deserialize)]
pub struct LookupQuery {
    pub q: String,
}

/// `GET /api/v1/siem/intel/lookup?q=`
pub async fn lookup_handler(Extension(ctx): Extension<AuthCtx>, Query(q): Query<LookupQuery>) -> Json<Value> {
    let v = q.q.trim().chars().take(512).collect::<String>();
    Json(json!({ "status": "ok", "q": v, "hits": lookup_for(&ctx.scope(), &v), "geo": crate::geomap::describe(&v) }))
}

#[derive(clickhouse::Row, Deserialize)]
struct IpRow {
    ip: String,
    alerts: u64,
    last: u64,
    max_level: u8,
    agents: Vec<String>,
}

/// `GET /api/v1/siem/intel/matches`: the tenant's alert IPs (last 24 h) that the feeds list.
pub async fn matches(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Json<Value> {
    let since = (chrono::Utc::now().timestamp_millis().max(0) as u64).saturating_sub(86_400_000);
    let rows = state
        .db
        .tenant_client(&ctx.scope())
        .query(
            "SELECT ip, count() AS alerts, max(timestamp) AS last, max(rule_level) AS max_level, groupUniqArray(10)(agent_name) AS agents \
             FROM (SELECT src_ip AS ip, timestamp, rule_level, agent_name FROM siem_alerts WHERE timestamp >= ? AND src_ip != '' \
                   UNION ALL SELECT dst_ip AS ip, timestamp, rule_level, agent_name FROM siem_alerts WHERE timestamp >= ? AND dst_ip != '') \
             GROUP BY ip ORDER BY alerts DESC LIMIT 5000",
        )
        .bind(since)
        .bind(since)
        .fetch_all::<IpRow>()
        .await
        .unwrap_or_default();
    let out: Vec<Value> = rows
        .into_iter()
        .filter(|r| r.ip.parse::<IpAddr>().is_ok_and(provigil_common::soar::is_public))
        .filter_map(|r| {
            let hits = lookup_for(&ctx.scope(), &r.ip);
            (!hits.is_empty()).then(|| json!({ "value": r.ip, "geo": crate::geomap::describe(&r.ip), "hits": hits, "alerts": r.alerts, "last_seen": r.last, "max_level": r.max_level, "agents": r.agents }))
        })
        .collect();
    Json(json!({ "status": "ok", "matches": out }))
}

#[cfg(test)]
mod watch_tests {
    use super::*;

    #[test]
    fn kinds_keys_and_tenant_scope() {
        assert_eq!((kind_of("203.0.113.9"), kind_of("2001:db8::1"), kind_of(&"a".repeat(64)), kind_of("evil.example.com")), (Some("ip"), Some("ip"), Some("hash"), Some("domain")));
        assert_eq!((kind_of("hello"), kind_of("a b.com"), kind_of(".com")), (None, None, None));
        assert_eq!(key_of(" Evil.Example.COM "), "evil.example.com");
        watchlists().write().unwrap().insert("t-watch".into(), vec![Watched { id: "1".into(), kind: "ip".into(), value: "203.0.113.9".into(), group: "apt-x".into(), added_by: "ana".into(), added_at: 0 }]);
        assert_eq!(watch_hits("t-watch", "203.0.113.9")[0].attack_type, "apt-x");
        assert!(watch_hits("other-tenant", "203.0.113.9").is_empty(), "a tenant's watchlist is its own");
        let alert = json!({ "data": { "tenant_id": "t-watch", "srcip": "203.0.113.9" } });
        assert_eq!(alert_hits(&alert).len(), 1);
    }
}

#[cfg(test)]
pub fn set_index_for_tests(rows: Vec<(String, String, String, String, String, String)>) {
    *index().write().unwrap() = build(rows);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(source: &str, kind: &str, value: &str) -> (String, String, String, String, String, String) {
        (source.into(), "c2".into(), "HIGH".into(), kind.into(), value.into(), format!("{source} {value}"))
    }

    #[test]
    fn index_and_lookups() {
        let ix = build(vec![row("feodo", "ip:port", "45.155.205.233:443"), row("threatfox", "ip", "45.155.205.233"), row("spamhaus", "cidr", "185.220.101.0/24"), row("urlhaus", "domain", "Evil.Example"), row("cisa_kev", "cve", "CVE-2024-3400")]);
        assert_eq!(ix.exact.get("45.155.205.233").map(|v| v.len()), Some(2), "ip:port and ip are one indicator, two sources");
        assert!(ix.exact.contains_key("evil.example") && ix.exact.contains_key("cve-2024-3400"));
        assert_eq!(lookup_in(&ix, "45.155.205.233").len(), 2);
        assert_eq!(lookup_in(&ix, "185.220.101.45")[0].source, "spamhaus", "inside a listed range");
        assert!(lookup_in(&ix, "8.8.8.8").is_empty());
        assert_eq!(lookup_in(&ix, "EVIL.example")[0].source, "urlhaus");
        assert_eq!(lookup_in(&ix, "cdn.evil.example")[0].source, "urlhaus", "a subdomain of a listed domain");
        assert!(lookup_in(&ix, "example").is_empty() && lookup_in(&ix, "notevil.example").is_empty());
        assert_eq!((ix.kinds["ip"], ix.kinds["cidr"], ix.kinds["domain"]), (1, 1, 1));
        assert_eq!(lookup_in(&ix, "cve-2024-3400").len(), 1);

        // the agents' list and its lookup
        let ix2 = build(vec![row("urlhaus", "domain", "Evil.Example"), row("threatfox", "domain", "x.workers.dev"), row("threatfox", "domain", "workers.dev"), row("threatfox", "domain", "www.google.com"), row("x", "url", "http://a.com/b"), row("x", "domain", "bad name.com")]);
        assert_eq!(bad_sites_file(&ix2), "evil.example\nx.workers.dev", "no platforms, no addresses, plain names only");
        assert_eq!(bad_site_in(&ix2, "cdn.EVIL.example."), Some(("evil.example".into(), "urlhaus".into())));
        assert_eq!(bad_site_in(&ix2, "y.workers.dev"), None);

        let wrong = build(vec![row("x", "ip", "8.8.8.8"), row("x", "ip", "192.168.1.1"), row("x", "domain", "raw.githubusercontent.com")]);
        assert!(wrong.exact.is_empty(), "a feed's mistakes are not indicators");
        let feeds = feed_rows(
            vec![("feodo".into(), "ip".into(), 3), ("manual".into(), "ip".into(), 1)],
            vec![SyncStatus { source: "feodo".into(), last_ok: 5, ..Default::default() }, SyncStatus { source: "otx".into(), needs_key: true, ..Default::default() }, SyncStatus { source: "sigma".into(), ..Default::default() }],
        );
        assert_eq!(feeds.iter().map(|f| f["source"].as_str().unwrap()).collect::<Vec<_>>(), ["feodo", "otx", "manual"]);
        assert_eq!((&feeds[0]["types"]["ip"], &feeds[0]["sync"]["last_ok"], &feeds[1]["sync"]["needs_key"]), (&json!(3), &json!(5), &json!(true)));

        let alert = json!({ "data": { "srcip": "45.155.205.233", "dstip": "10.0.0.5", "url": "http://evil.example/x.exe" }, "syscheck": { "sha256_after": "" } });
        let mut want = vec!["45.155.205.233".to_string(), "evil.example".to_string()];
        want.sort();
        assert_eq!(indicators(&alert), want, "private IPs and empty fields are not indicators");
        assert_eq!(indicators(&alert).iter().filter(|i| !lookup_in(&ix, i).is_empty()).count(), 2);
    }
}
