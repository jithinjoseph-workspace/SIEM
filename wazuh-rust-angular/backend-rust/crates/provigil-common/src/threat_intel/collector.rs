//! The public threat feeds into the platform's one indicator table, `ndr.threat_intel`.
//! siem-api runs this for every product; the NDR engine and the SIEM only read the table. Each feed has
//! its own schedule and recorded outcome (`sync_status`), and an indicator leaves the table when its
//! feed stops listing it (full lists) or when it is too old to mean anything (feeds of recent finds).

use std::collections::HashSet;
use std::time::Duration;

use clickhouse::Client;
use serde_json::Value;
use tracing::{info, warn};

use crate::sync_status::{self, SyncStatus};
use crate::threat_intel::{feeds::*, *};

const HOUR: i64 = 3600;

/// Every feed and how often it is fetched.
const FEEDS: [(&str, i64); 10] = [
    ("cisa_kev", 6 * HOUR),
    ("abuseipdb", 6 * HOUR),
    ("otx", 6 * HOUR),
    ("emerging_threats", 6 * HOUR),
    ("feodo", 6 * HOUR),
    ("sslbl", 6 * HOUR),
    ("spamhaus_drop", 6 * HOUR),
    ("urlhaus", 6 * HOUR),
    ("threatfox", 6 * HOUR),
    // its API gives the newest 100 samples only, about four hours of them
    ("malwarebazaar", HOUR),
];

/// How long an indicator stays after its feed last gave it. Full lists repeat all they hold at every
/// fetch, so a week covers an outage; the abuse.ch and OTX feeds give each find once.
fn keep_days(source: &str, ioc_type: &str) -> i64 {
    match (source, ioc_type) {
        ("urlhaus" | "threatfox" | "malwarebazaar" | "otx", "hash") => 90,
        ("urlhaus" | "threatfox" | "otx", _) => 30,
        _ => 7,
    }
}

enum Failed {
    /// Switched off until someone enters the key.
    NoKey(&'static str),
    Error(String),
}

impl From<String> for Failed {
    fn from(e: String) -> Self {
        Failed::Error(e)
    }
}

/// Fetches every feed that is due and stores what is new; the number of indicators stored.
pub async fn collect_due(ch: &Client) -> Result<usize, String> {
    let recorded = sync_status::all(ch).await.map_err(|e| format!("sync status not read: {e}"))?;
    let now = chrono::Utc::now().timestamp();
    let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).user_agent("ProVigil/1.0").build().map_err(|e| e.to_string())?;
    let mut fetches = tokio::task::JoinSet::new();
    for (source, every) in FEEDS {
        let before = recorded.iter().find(|s| s.source == source).cloned().unwrap_or_default();
        let before = SyncStatus { source: source.into(), every, ..before };
        if before.due(now) {
            let (http, ch) = (http.clone(), ch.clone());
            fetches.spawn(async move { (before, fetch(source, &http, &ch).await) });
        }
    }
    let mut stored = 0;
    while let Some(done) = fetches.join_next().await {
        let Ok((before, got)) = done else { continue };
        let source = before.source.clone();
        let outcome = match got {
            Ok(entries) => store(ch, &source, &entries).await.map(|n| (entries.len(), n)).map_err(Failed::Error),
            Err(e) => Err(e),
        };
        let status = match outcome {
            Ok((items, added)) => {
                info!("threat feed {source}: {items} indicators, {added} new");
                stored += added;
                SyncStatus { last_ok: now, items: items as u64, added: added as u64, error: String::new(), needs_key: false, ..before }
            }
            Err(Failed::NoKey(m)) => SyncStatus { error: m.into(), needs_key: true, ..before },
            Err(Failed::Error(e)) => {
                warn!("threat feed {source} not collected: {e}");
                SyncStatus { error: e, needs_key: false, ..before }
            }
        };
        sync_status::record(ch, &SyncStatus { last_try: now, ..status }).await;
    }
    Ok(stored)
}

async fn fetch(source: &str, http: &reqwest::Client, ch: &Client) -> Result<Vec<ThreatIntelEntry>, Failed> {
    let entries = match source {
        "cisa_kev" => parse_cisa_kev(&json(http.get(FEED_CISA_KEV)).await?),
        "abuseipdb" => {
            let key = api_key(ch, "ABUSEIPDB_API_KEY", "abuseipdb_api_key").await.ok_or(Failed::NoKey("Needs an AbuseIPDB key (ABUSEIPDB_API_KEY)"))?;
            parse_abuseipdb(&json(http.get(FEED_ABUSEIPDB).header("Key", key).header("Accept", "application/json")).await?)
        }
        "otx" => {
            let key = api_key(ch, "OTX_API_KEY", "otx_api_key").await.ok_or(Failed::NoKey("Needs an AlienVault OTX key (OTX_API_KEY)"))?;
            parse_otx(&json(http.get(FEED_OTX).header("X-OTX-API-KEY", key)).await?)
        }
        "emerging_threats" => parse_emerging_threats(&text(http.get(FEED_EMERGING_THREATS)).await?),
        "feodo" => {
            let data = json(http.get(FEED_FEODO)).await?;
            // no botnet server online is a good answer
            if data.is_array() {
                return Ok(parse_feodo(&data));
            }
            vec![]
        }
        "sslbl" => parse_sslbl_ja3(&text(http.get(FEED_SSLBL_JA3)).await?),
        "spamhaus_drop" => {
            let mut all = parse_spamhaus_drop(&text(http.get(FEED_SPAMHAUS_DROP)).await?, "DROP");
            all.extend(parse_spamhaus_drop(&text(http.get(FEED_SPAMHAUS_EDROP)).await?, "EDROP"));
            all
        }
        "urlhaus" => parse_urlhaus(&json(http.get(FEED_URLHAUS).header("Auth-Key", abusech_key()?)).await?),
        "threatfox" => {
            let body = serde_json::json!({ "query": "get_iocs", "days": 3 });
            parse_threatfox(&json(http.post(FEED_THREATFOX).header("Auth-Key", abusech_key()?).json(&body)).await?)
        }
        "malwarebazaar" => parse_malwarebazaar(&json(http.post(FEED_MALWAREBAZAAR).header("Auth-Key", abusech_key()?).form(&[("query", "get_recent"), ("selector", "100")])).await?),
        other => return Err(Failed::Error(format!("unknown feed {other}"))),
    };
    // these feeds are never empty: the address or the format changed
    if entries.is_empty() {
        return Err(Failed::Error("The answer holds no indicators: the feed's address or format may have changed".into()));
    }
    Ok(entries)
}

/// abuse.ch's free key, for all its APIs.
fn abusech_key() -> Result<String, Failed> {
    env("ABUSECH_AUTH_KEY").ok_or(Failed::NoKey("Needs a free abuse.ch Auth-Key (ABUSECH_AUTH_KEY)"))
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

/// A feed's key from the environment, or from the platform settings.
async fn api_key(ch: &Client, var: &str, setting: &str) -> Option<String> {
    if let Some(k) = env(var) {
        return Some(k);
    }
    let v: String = ch.query("SELECT value FROM ndr.settings FINAL WHERE key = ?").bind(setting).fetch_one().await.ok()?;
    Some(v.trim().to_string()).filter(|k| !k.is_empty())
}

async fn answer(req: reqwest::RequestBuilder) -> Result<reqwest::Response, String> {
    // without_url: an address can hold a key, and this text reaches the console
    let resp = req.send().await.map_err(|e| format!("Not reached: {}", e.without_url()))?;
    match resp.status().as_u16() {
        200..=299 => Ok(resp),
        401 | 403 => Err(format!("Refused (HTTP {}): check the API key", resp.status().as_u16())),
        410 => Err("This feed address was closed (HTTP 410)".into()),
        code => Err(format!("HTTP {code}")),
    }
}

async fn json(req: reqwest::RequestBuilder) -> Result<Value, String> {
    answer(req).await?.json().await.map_err(|e| format!("Unreadable answer: {}", e.without_url()))
}

async fn text(req: reqwest::RequestBuilder) -> Result<String, String> {
    answer(req).await?.text().await.map_err(|e| format!("Unreadable answer: {}", e.without_url()))
}

// ── the table ────────────────────────────────────────────────────────────────

/// `ndr.threat_intel`, as ndr/config/clickhouse/init.sql has it, for an install without that file.
pub const TABLE_DDL: &str = "CREATE TABLE IF NOT EXISTS ndr.threat_intel (
    id String DEFAULT generateUUIDv4(), source String, attack_type String, severity String DEFAULT 'MEDIUM',
    ioc_type String DEFAULT '', ioc_value String DEFAULT '', description String DEFAULT '', raw String DEFAULT '{}',
    collected_at DateTime DEFAULT now(), expires_at DateTime DEFAULT now() + INTERVAL 7 DAY, threat_pattern String DEFAULT ''
) ENGINE = MergeTree ORDER BY (attack_type, collected_at) TTL expires_at";

/// Older tables dropped every indicator 30 days after its collection, whatever its expiry said.
pub const TABLE_TTL: &str = "ALTER TABLE ndr.threat_intel MODIFY TTL expires_at";

/// Whether the table still has that older rule.
pub async fn table_ttl_is_old(ch: &Client) -> bool {
    ch.query("SELECT count() FROM system.tables WHERE database = 'ndr' AND name = 'threat_intel' AND engine_full LIKE '%TTL collected_at%'").fetch_one::<u64>().await.unwrap_or(0) > 0
}

#[derive(serde::Serialize, clickhouse::Row)]
struct Row<'a> {
    source: &'a str,
    attack_type: &'a str,
    severity: &'a str,
    ioc_type: &'a str,
    ioc_value: &'a str,
    description: &'a str,
    threat_pattern: &'a str,
    expires_at: u32,
}

/// Stores the entries the table lacks or that expire within a day (still listed: renewed).
async fn store(ch: &Client, source: &str, entries: &[ThreatIntelEntry]) -> Result<usize, String> {
    let known: HashSet<(String, String, String)> = ch
        .query("SELECT DISTINCT ioc_type, ioc_value, attack_type FROM ndr.threat_intel WHERE source = ? AND expires_at > now() + INTERVAL 1 DAY")
        .bind(source)
        .fetch_all()
        .await
        .map_err(|e| format!("Stored indicators not read: {e}"))?
        .into_iter()
        .collect();
    let mut seen = HashSet::new();
    let new: Vec<&ThreatIntelEntry> = entries
        .iter()
        .filter(|e| {
            let key = (e.ioc_type.clone(), e.ioc_value.clone(), e.attack_type.clone());
            !known.contains(&key) && seen.insert(key)
        })
        .collect();
    if new.is_empty() {
        return Ok(0);
    }
    let now = chrono::Utc::now().timestamp();
    let failed = |e: clickhouse::error::Error| format!("Indicators not stored: {e}");
    let mut insert = ch.insert("ndr.threat_intel").map_err(failed)?;
    for e in &new {
        insert
            .write(&Row {
                source,
                attack_type: &e.attack_type,
                severity: &e.severity,
                ioc_type: &e.ioc_type,
                ioc_value: &e.ioc_value,
                description: &e.description,
                threat_pattern: &e.threat_pattern,
                expires_at: (now + keep_days(source, &e.ioc_type) * 86_400) as u32,
            })
            .await
            .map_err(failed)?;
    }
    insert.end().await.map_err(failed)?;
    Ok(new.len())
}

/// The SIEM's own table of before (`ndr.siem_threat_intel`) into the shared one, once: before the first
/// collection here. Only the feeds that give each find once; the full lists are fetched again anyway.
/// The age comes from the feed's own text; an entry without one stays a week.
pub async fn adopt_siem_table(ch: &Client) -> Result<(), String> {
    let e = |e: clickhouse::error::Error| e.to_string();
    let old: u64 = ch.query("SELECT count() FROM system.tables WHERE database = 'ndr' AND name = 'siem_threat_intel'").fetch_one().await.map_err(e)?;
    if old == 0 || sync_status::all(ch).await.map_err(e)?.iter().any(|s| s.source == "threatfox") {
        return Ok(());
    }
    ch.query(
        "INSERT INTO ndr.threat_intel (source, attack_type, severity, ioc_type, ioc_value, description, threat_pattern, collected_at, expires_at) \
         SELECT source, attack_type, severity, ioc_type, ioc_value, description, threat_pattern, seen, until FROM ( \
           SELECT *, if(ioc_type = 'hash', 90, 30) AS days, \
             ifNull(toDateTime(toDateOrNull(extract(threat_pattern, '(??:First seen: |Added: |first_seen:)([0-9]{4}-[0-9]{2}-[0-9]{2})'))), now() - toIntervalDay(days - 7)) AS seen, \
             seen + toIntervalDay(days) AS until \
           FROM ndr.siem_threat_intel FINAL WHERE source IN ('urlhaus', 'threatfox', 'malwarebazaar') AND ioc_value != '') \
         WHERE until > now() AND (source, ioc_value) NOT IN (SELECT source, ioc_value FROM ndr.threat_intel WHERE expires_at > now())",
    )
    .execute()
    .await
    .map_err(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_lists_expire_soon_and_hashes_stay_longest() {
        assert_eq!((keep_days("spamhaus_drop", "cidr"), keep_days("threatfox", "ip"), keep_days("threatfox", "hash"), keep_days("malwarebazaar", "hash")), (7, 30, 90, 90));
    }

    /// Against a throwaway ClickHouse with an empty `ndr` database: what a feed gives is stored once and
    /// renewed, and the SIEM's older table is taken over. Run: CLICKHOUSE_URL=... cargo test adopted -- --ignored
    #[tokio::test]
    #[ignore]
    async fn stored_once_renewed_before_expiry_and_the_old_table_adopted() {
        let ch = crate::clickhouse::ClickHouseConfig::from_env().build_client();
        let run = |q: &'static str| {
            let ch = ch.clone();
            async move { ch.query(q).execute().await.unwrap() }
        };
        run("CREATE TABLE IF NOT EXISTS ndr.settings (key String, value String, updated_at DateTime DEFAULT now()) ENGINE = ReplacingMergeTree(updated_at) ORDER BY key").await;
        run(TABLE_DDL).await;
        run("CREATE TABLE ndr.siem_threat_intel (id String, source String, attack_type String, severity String, ioc_type String, ioc_value String, description String, threat_pattern String) ENGINE = ReplacingMergeTree ORDER BY (ioc_type, ioc_value)").await;
        run("INSERT INTO ndr.siem_threat_intel SELECT '', s, 'c2', 'HIGH', t, v, '', p FROM VALUES('s String, t String, v String, p String', \
             ('threatfox', 'ip', '203.0.113.1', concat('x. First seen: ', toString(today() - 10), ' 04:36:00 UTC')), \
             ('threatfox', 'ip', '203.0.113.2', concat('x. First seen: ', toString(today() - 40), ' 04:36:00 UTC')), \
             ('malwarebazaar', 'hash', 'aa', concat('first_seen:', toString(today() - 40))), \
             ('urlhaus', 'domain', 'evil.example', 'no date'), ('feodo', 'ip', '203.0.113.3', 'fetched again'))").await;
        adopt_siem_table(&ch).await.unwrap();
        let left = || async { ch.query("SELECT ioc_value, dateDiff('day', now(), expires_at) FROM ndr.threat_intel WHERE source != 'test' ORDER BY ioc_value").fetch_all::<(String, i64)>().await.unwrap() };
        let got = left().await;
        assert_eq!(got.iter().map(|g| g.0.as_str()).collect::<Vec<_>>(), ["203.0.113.1", "aa", "evil.example"]);
        assert!((18..=20).contains(&got[0].1) && (48..=50).contains(&got[1].1) && (6..=7).contains(&got[2].1), "{got:?}");
        adopt_siem_table(&ch).await.unwrap();
        assert_eq!(left().await.len(), 3, "nothing twice");

        let entry = |v: &str| ThreatIntelEntry { source: "test".into(), attack_type: "c2".into(), severity: "HIGH".into(), ioc_type: "ip".into(), ioc_value: v.into(), description: "a ? mark".into(), threat_pattern: String::new() };
        assert_eq!(store(&ch, "test", &[entry("198.51.100.1"), entry("198.51.100.1"), entry("198.51.100.2")]).await, Ok(2));
        assert_eq!(store(&ch, "test", &[entry("198.51.100.1")]).await, Ok(0));
        run("ALTER TABLE ndr.threat_intel UPDATE expires_at = now() + INTERVAL 5 HOUR WHERE ioc_value = '198.51.100.1' SETTINGS mutations_sync = 2").await;
        assert_eq!(store(&ch, "test", &[entry("198.51.100.1")]).await, Ok(1), "still listed: renewed before it expires");
        let ti = ThreatIntel::new();
        ti.load(&ch, &[("ip".into(), "192.0.2.9".into())]).await.unwrap();
        assert!(ti.is_malicious_ip("198.51.100.2") && ti.is_malicious_ip("192.0.2.9") && ti.is_malicious_domain("www.evil.example"));
    }
}
