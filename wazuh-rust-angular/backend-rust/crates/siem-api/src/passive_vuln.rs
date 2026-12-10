//! Passive vulnerability check (specs/passive-vulnerabilities.md): server software the network
//! sensors see (Zeek software.log: SSH, HTTP, FTP, mail and database banners) matched to CVEs.
//!
//! Every 6 hours per client: the last 7 days of `software` events give (host, product, version).
//! Each known product's CVEs come from the NVD CVE API (by product, no version) and are cached for
//! 7 days in `siem_nvd_products` (shared, default database); the version-range matching is ours
//! (`affected`). Findings go to `siem_passive_vulns`, one batch per run. CISA KEV from the intel feeds.
//! `GET /api/v1/vulnerabilities/passive`. NVD_API_KEY raises NVD's rate limit; sites without
//! internet reach get no results (logged).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS siem_passive_vulns (ip String, product String, version String, software_type String, cve String, score Float32, severity String, kev UInt8, run_at UInt64) \
     ENGINE = ReplacingMergeTree(run_at) ORDER BY (ip, product, cve) TTL toDateTime(run_at) + INTERVAL 30 DAY",
    "CREATE TABLE IF NOT EXISTS siem_nvd_products (product String, doc String, fetched_at UInt64) ENGINE = ReplacingMergeTree(fetched_at) ORDER BY product",
];
const RUN_EVERY: Duration = Duration::from_secs(6 * 3600);
const CACHE_SECS: u64 = 7 * 86_400;
const NVD: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Zeek software name (lower case) → NVD (vendor, product) pairs.
pub fn cpe_for(name: &str) -> &'static [(&'static str, &'static str)] {
    match name.trim().to_lowercase().as_str() {
        "openssh" => &[("openbsd", "openssh")],
        "apache" | "apache httpd" | "httpd" => &[("apache", "http_server")],
        "nginx" => &[("f5", "nginx"), ("nginx", "nginx")],
        "microsoft-iis" | "iis" => &[("microsoft", "internet_information_services")],
        "lighttpd" => &[("lighttpd", "lighttpd")],
        "vsftpd" => &[("beasts", "vsftpd")],
        "proftpd" => &[("proftpd", "proftpd")],
        "pure-ftpd" => &[("pureftpd", "pure-ftpd")],
        "filezilla server" => &[("filezilla-project", "filezilla_server")],
        "postfix" => &[("postfix", "postfix")],
        "exim" => &[("exim", "exim")],
        "sendmail" => &[("sendmail", "sendmail")],
        "dropbear" | "dropbear_ssh" => &[("dropbear_ssh_project", "dropbear_ssh")],
        "openssl" => &[("openssl", "openssl")],
        "php" => &[("php", "php")],
        "apache-coyote" | "tomcat" | "apache tomcat" => &[("apache", "tomcat")],
        "jetty" => &[("eclipse", "jetty")],
        "squid" => &[("squid-cache", "squid")],
        "mysql" => &[("oracle", "mysql"), ("mysql", "mysql")],
        "mariadb" => &[("mariadb", "mariadb")],
        "postgresql" => &[("postgresql", "postgresql")],
        "libssh" => &[("libssh", "libssh")],
        _ => &[],
    }
}

// ───────────────────────── versions ─────────────────────────

#[derive(Debug, PartialEq, Eq, Clone)]
enum Seg {
    N(u64),
    A(String),
}

fn segs(v: &str) -> Vec<Seg> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<Seg>| {
        if !cur.is_empty() {
            out.push(match cur.parse::<u64>() { Ok(n) => Seg::N(n), Err(_) => Seg::A(cur.to_lowercase()) });
            cur.clear();
        }
    };
    for c in v.chars() {
        if !c.is_ascii_alphanumeric() {
            flush(&mut cur, &mut out);
        } else if cur.chars().last().map(|l| l.is_ascii_digit() != c.is_ascii_digit()).unwrap_or(false) {
            flush(&mut cur, &mut out);
            cur.push(c);
        } else {
            cur.push(c);
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// Compares versions segment by segment: numbers as numbers, letters as text; a missing
/// segment counts as 0 ("1.2" == "1.2.0"); a letter part sorts after its base ("8.2p1" > "8.2").
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    let (x, y) = (segs(a), segs(b));
    for i in 0..x.len().max(y.len()) {
        let o = match (x.get(i), y.get(i)) {
            (Some(Seg::N(p)), Some(Seg::N(q))) => p.cmp(q),
            (Some(Seg::A(p)), Some(Seg::A(q))) => p.cmp(q),
            (Some(Seg::N(_)), Some(Seg::A(_))) => Ordering::Greater,
            (Some(Seg::A(_)), Some(Seg::N(_))) => Ordering::Less,
            (Some(Seg::N(p)), None) => p.cmp(&0),
            (None, Some(Seg::N(q))) => 0.cmp(q),
            (Some(Seg::A(_)), None) => Ordering::Greater,
            (None, Some(Seg::A(_))) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// One vulnerable CPE match of a CVE, reduced to what the version check needs.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct Range {
    /// exact version from the CPE ("*" when a range)
    pub v: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub si: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub se: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ei: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ee: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CveEntry {
    pub id: String,
    pub score: f32,
    pub severity: String,
    pub ranges: Vec<Range>,
}

pub fn affected(version: &str, r: &Range) -> bool {
    use Ordering::*;
    if r.v != "*" && r.v != "-" && !r.v.is_empty() {
        return cmp_version(version, &r.v) == Equal;
    }
    if r.si.is_empty() && r.se.is_empty() && r.ei.is_empty() && r.ee.is_empty() {
        return false; // "every version": too broad to claim from a banner
    }
    (r.si.is_empty() || cmp_version(version, &r.si) != Less)
        && (r.se.is_empty() || cmp_version(version, &r.se) == Greater)
        && (r.ei.is_empty() || cmp_version(version, &r.ei) != Greater)
        && (r.ee.is_empty() || cmp_version(version, &r.ee) == Less)
}

/// An NVD CVE API page → the CVEs with their vulnerable ranges for (vendor, product).
pub fn parse_nvd(page: &Value, vendor: &str, product: &str) -> Vec<CveEntry> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut out = Vec::new();
    for item in page["vulnerabilities"].as_array().into_iter().flatten() {
        let cve = &item["cve"];
        let mut ranges = Vec::new();
        for cfg in cve["configurations"].as_array().into_iter().flatten() {
            for node in cfg["nodes"].as_array().into_iter().flatten() {
                for m in node["cpeMatch"].as_array().into_iter().flatten() {
                    let parts: Vec<&str> = m["criteria"].as_str().unwrap_or("").split(':').collect();
                    if m["vulnerable"] != true || parts.len() < 7 || parts[2] != "a" || parts[4] != product || (parts[3] != vendor && parts[3] != "*") {
                        continue;
                    }
                    // version + update ("8.2" + "p1"), as banners show them
                    let mut v = parts[5].to_string();
                    if !matches!(parts[6], "*" | "-" | "") && v != "*" {
                        v.push_str(parts[6]);
                    }
                    ranges.push(Range { v, si: s(m, "versionStartIncluding"), se: s(m, "versionStartExcluding"), ei: s(m, "versionEndIncluding"), ee: s(m, "versionEndExcluding") });
                }
            }
        }
        if ranges.is_empty() {
            continue;
        }
        let metric = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"].iter().find_map(|k| cve["metrics"][k].as_array().and_then(|a| a.first()));
        let score = metric.and_then(|m| m["cvssData"]["baseScore"].as_f64()).unwrap_or(0.0) as f32;
        let severity = metric.map(|m| m["cvssData"]["baseSeverity"].as_str().or(m["baseSeverity"].as_str()).unwrap_or("").to_uppercase()).unwrap_or_default();
        out.push(CveEntry { id: s(cve, "id"), score, severity, ranges });
    }
    out
}

/// "8.2" + addl "p1" → "8.2p1" (OpenSSH style); other addl text (distribution builds) is dropped.
pub fn banner_version(major: i64, minor: i64, minor2: i64, minor3: i64, addl: &str) -> String {
    if major < 0 {
        return String::new();
    }
    let mut v = major.to_string();
    for p in [minor, minor2, minor3] {
        if p < 0 {
            break;
        }
        v.push_str(&format!(".{p}"));
    }
    let a = addl.trim();
    if a.len() <= 3 && a.starts_with('p') && a[1..].chars().all(|c| c.is_ascii_digit()) && a.len() > 1 {
        v.push_str(a);
    }
    v
}

// ───────────────────────── NVD fetch and cache ─────────────────────────

fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(60)).user_agent("ProVigil").build().expect("http client"))
}

async fn fetch_product(vendor: &str, product: &str) -> Result<Vec<CveEntry>, String> {
    let key = std::env::var("NVD_API_KEY").ok().filter(|k| !k.is_empty());
    // without a key NVD allows 5 requests in 30 seconds
    let pause = if key.is_some() { Duration::from_millis(700) } else { Duration::from_secs(7) };
    let (mut start, mut out) = (0u64, Vec::new());
    loop {
        let mut req = http().get(NVD).query(&[("virtualMatchString", format!("cpe:2.3:a:{vendor}:{product}")), ("startIndex", start.to_string()), ("resultsPerPage", "2000".into())]);
        if let Some(k) = &key {
            req = req.header("apiKey", k);
        }
        let page: Value = req.send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        let n = page["vulnerabilities"].as_array().map(|a| a.len() as u64).unwrap_or(0);
        out.extend(parse_nvd(&page, vendor, product));
        start += n;
        tokio::time::sleep(pause).await;
        if n == 0 || start >= page["totalResults"].as_u64().unwrap_or(0) {
            return Ok(out);
        }
    }
}

/// The product's CVEs: cached for 7 days, else NVD (a stale copy if NVD fails).
async fn product_cves(state: &AppState, vendor: &str, product: &str) -> Vec<CveEntry> {
    let id = format!("{vendor}:{product}");
    let ch = state.db.tenant_client(crate::tenancy::DEFAULT_TENANT);
    let cached = ch.query("SELECT doc, fetched_at FROM siem_nvd_products FINAL WHERE product = ?").bind(&id).fetch_all::<(String, u64)>().await.unwrap_or_default();
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    if let Some((doc, at)) = cached.first() {
        if now.saturating_sub(*at) < CACHE_SECS {
            return serde_json::from_str(doc).unwrap_or_default();
        }
    }
    match fetch_product(vendor, product).await {
        Ok(list) => {
            let _ = ch.query("INSERT INTO siem_nvd_products (product, doc, fetched_at) VALUES (?, ?, ?)").bind(&id).bind(serde_json::to_string(&list).unwrap_or_default()).bind(now).execute().await;
            list
        }
        Err(e) => {
            tracing::warn!("passive vulnerabilities: NVD lookup of {id} failed: {e}");
            cached.first().and_then(|(d, _)| serde_json::from_str(d).ok()).unwrap_or_default()
        }
    }
}

// ───────────────────────── the pass ─────────────────────────

#[derive(clickhouse::Row, Deserialize)]
struct SoftwareRow {
    ip: String,
    name: String,
    software_type: String,
    major: i64,
    minor: i64,
    minor2: i64,
    minor3: i64,
    addl: String,
}

#[derive(clickhouse::Row, Serialize, Deserialize, Debug, Clone)]
pub struct Finding {
    pub ip: String,
    pub product: String,
    pub version: String,
    pub software_type: String,
    pub cve: String,
    pub score: f32,
    pub severity: String,
    pub kev: u8,
    pub run_at: u64,
}

pub async fn run(state: &AppState, tenant: &str) -> Result<usize, String> {
    let ch = state.db.tenant_client(tenant);
    // dotted keys are literal in Zeek JSON; -1 = absent. Servers only: client banners
    // (browsers, SSH clients) are too noisy to call vulnerabilities.
    let rows = ch
        .query("SELECT JSONExtractString(raw, 'host') AS ip, JSONExtractString(raw, 'name') AS name, JSONExtractString(raw, 'software_type') AS software_type, \
                if(JSONHas(raw, 'version.major'), JSONExtractInt(raw, 'version.major'), -1) AS major, \
                if(JSONHas(raw, 'version.minor'), JSONExtractInt(raw, 'version.minor'), -1) AS minor, \
                if(JSONHas(raw, 'version.minor2'), JSONExtractInt(raw, 'version.minor2'), -1) AS minor2, \
                if(JSONHas(raw, 'version.minor3'), JSONExtractInt(raw, 'version.minor3'), -1) AS minor3, \
                JSONExtractString(raw, 'version.addl') AS addl \
                FROM ndr_events WHERE event_type = 'software' AND timestamp > now() - INTERVAL 7 DAY \
                AND (position(JSONExtractString(raw, 'software_type'), 'SERVER') > 0) \
                GROUP BY ip, name, software_type, major, minor, minor2, minor3, addl LIMIT 20000")
        .fetch_all::<SoftwareRow>()
        .await
        .map_err(|e| e.to_string())?;
    let run_at = chrono::Utc::now().timestamp().max(0) as u64;
    let mut cache: HashMap<String, Vec<CveEntry>> = HashMap::new();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in rows {
        let version = banner_version(r.major, r.minor, r.minor2, r.minor3, &r.addl);
        if r.ip.is_empty() || version.is_empty() {
            continue;
        }
        for (vendor, product) in cpe_for(&r.name) {
            let key = format!("{vendor}:{product}");
            if !cache.contains_key(&key) {
                let list = product_cves(state, vendor, product).await;
                cache.insert(key.clone(), list);
            }
            for c in &cache[&key] {
                if c.ranges.iter().any(|rg| affected(&version, rg)) && seen.insert((r.ip.clone(), product.to_string(), c.id.clone())) {
                    let kev = crate::intel::lookup(&c.id).iter().any(|h| h.source == "cisa_kev") as u8;
                    out.push(Finding { ip: r.ip.clone(), product: product.to_string(), version: version.clone(), software_type: r.software_type.clone(), cve: c.id.clone(), score: c.score, severity: c.severity.clone(), kev, run_at });
                }
            }
        }
    }
    let n = out.len();
    let mut ins = ch.insert("siem_passive_vulns").map_err(|e| e.to_string())?;
    for f in &out {
        ins.write(f).await.map_err(|e| e.to_string())?;
    }
    ins.end().await.map_err(|e| e.to_string())?;
    Ok(n)
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(300)).await;
        loop {
            let mut tenants: Vec<String> = state.tenants.read().unwrap().iter().filter(|t| t.active).map(|t| crate::tenancy::normalize_tenant(&t.id)).collect();
            tenants.push(crate::tenancy::DEFAULT_TENANT.to_string());
            tenants.dedup();
            for t in tenants {
                match run(&state, &t).await {
                    Ok(n) if n > 0 => tracing::info!("passive vulnerabilities for {t}: {n}"),
                    Ok(_) => {}
                    Err(e) => tracing::debug!("passive vulnerabilities for {t}: {e}"),
                }
            }
            tokio::time::sleep(RUN_EVERY).await;
        }
    });
}

/// `GET /api/v1/vulnerabilities/passive`: the latest run, highest score first.
pub async fn get_passive(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Json<Value> {
    let rows = state
        .db
        .tenant_client(&ctx.scope())
        .query("SELECT ?fields FROM siem_passive_vulns FINAL WHERE run_at = (SELECT max(run_at) FROM siem_passive_vulns) ORDER BY kev DESC, score DESC LIMIT 5000")
        .fetch_all::<Finding>()
        .await
        .unwrap_or_default();
    Json(json!({ "status": "ok", "findings": rows }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare() {
        assert_eq!(cmp_version("8.2p1", "8.2"), Ordering::Greater);
        assert_eq!(cmp_version("8.2p1", "9.3p2"), Ordering::Less);
        assert_eq!(cmp_version("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(cmp_version("2.4.10", "2.4.9"), Ordering::Greater);
        assert_eq!(cmp_version("1.18.0", "1.18.0"), Ordering::Equal);
    }

    #[test]
    fn ranges() {
        let r = |v: &str, si: &str, ee: &str| Range { v: v.into(), si: si.into(), ee: ee.into(), ..Default::default() };
        assert!(affected("8.2p1", &r("*", "", "9.3p2")));
        assert!(!affected("9.3p2", &r("*", "", "9.3p2")));
        assert!(affected("2.4.49", &r("2.4.49", "", "")));
        assert!(!affected("2.4.50", &r("2.4.49", "", "")));
        assert!(!affected("1.0", &r("*", "", "")), "an open range is not a finding");
        assert!(!affected("2.3.9", &r("*", "2.4.0", "2.4.52")));
        assert!(affected("2.4.0", &r("*", "2.4.0", "2.4.52")));
    }

    #[test]
    fn nvd_page_and_banner() {
        let page = json!({ "totalResults": 2, "vulnerabilities": [
            { "cve": { "id": "CVE-2023-38408", "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": 9.8, "baseSeverity": "CRITICAL" } }] },
              "configurations": [{ "nodes": [{ "cpeMatch": [
                  { "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.3" },
                  { "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:9.3:-:*:*:*:*:*:*" },
                  { "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*" },
                  { "vulnerable": false, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*" } ] }] }] } },
            { "cve": { "id": "CVE-X", "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*" }] }] }] } } ] });
        let l = parse_nvd(&page, "openbsd", "openssh");
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].score, l[0].severity.as_str(), l[0].ranges.len()), (9.8, "CRITICAL", 3));
        assert_eq!(l[0].ranges[2].v, "9.3p1");
        let v = banner_version(8, 2, -1, -1, "p1");
        assert_eq!(v, "8.2p1");
        assert!(l[0].ranges.iter().any(|r| affected(&v, r)));
        assert!(l[0].ranges.iter().any(|r| affected("9.3p1", r)));
        assert!(!l[0].ranges.iter().any(|r| affected("9.4p1", r)));
        assert_eq!(banner_version(2, 4, 41, -1, "Ubuntu"), "2.4.41");
        assert_eq!(cpe_for("Microsoft-IIS"), &[("microsoft", "internet_information_services")]);
    }
}
