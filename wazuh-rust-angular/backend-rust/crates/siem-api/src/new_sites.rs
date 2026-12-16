//! Suspicious new websites (endpoint policy rule kind `new_sites`): sites no threat list knows yet.
//!
//! Every site name the Windows agents see looked up (Sysmon 22, or the agent's own `site_seen`
//! report without Sysmon), in any program, is kept per organisation with the time it was first seen
//! (`siem_sites_seen`, filled once from the stored events). From that, with a rule in force:
//! - 940306: a site new to the organisation that imitates a known brand, or one of its own sites
//!   (the rule's targets): changed letters, a brand next to a sign-in word, a brand's address in
//!   front of someone else's domain;
//! - 940307: a program, script or archive downloaded from such a site, or from one first seen within
//!   a day (Sysmon 15: the mark browsers put on downloads, with the address);
//! - 940308: a site first seen now whose domain was registered within 30 days. Asks rdap.org, so
//!   the site's name leaves the platform: only with the rule's `domain_age` on.
//!
//! A site that is merely new raises nothing by itself: there are many every day.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex, OnceLock, RwLock};
use std::time::Duration;

use serde_json::Value;

use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_sites_seen (domain String, first_seen UInt64) ENGINE = MergeTree ORDER BY domain";

pub const RULE_LOOKALIKE: u32 = 940306;
pub const RULE_DOWNLOAD: u32 = 940307;
pub const RULE_YOUNG: u32 = 940308;

const DAY: u64 = 86_400;
/// An organisation's sites are learned this long before "new" means anything.
const LEARNING: u64 = 3 * DAY;
/// A look-alike first seen longer ago is one the organisation uses.
const RECENT: u64 = 30 * DAY;
/// A download without an address is tied to the new sites the computer opened this long before.
const JUST_VISITED: u64 = 600;
/// shortcut: past this many sites per organisation new ones are not kept; a longer history would need a lookup in ClickHouse
const MAX_SITES: usize = 500_000;

/// (brand, its own domains): never look-alikes themselves.
const BRANDS: &[(&str, &[&str])] = &[
    ("microsoft", &["microsoft.com", "microsoftonline.com", "microsoft.net", "cloud.microsoft", "microsoftstore.com"]),
    ("office365", &["office365.com", "office365.us"]),
    ("outlook", &["outlook.com"]),
    ("onedrive", &["onedrive.com"]),
    ("sharepoint", &["sharepoint.com", "sharepointonline.com"]),
    ("google", &["google.com", "withgoogle.com", "googlemail.com"]),
    ("gmail", &["gmail.com"]),
    ("apple", &["apple.com"]),
    ("icloud", &["icloud.com", "icloud-content.com"]),
    ("amazon", &["amazon.com", "amazonaws.com", "amazon-adsystem.com"]),
    ("paypal", &["paypal.com", "paypal.me", "paypalobjects.com"]),
    ("facebook", &["facebook.com", "facebook.net", "facebookmail.com"]),
    ("instagram", &["instagram.com"]),
    ("whatsapp", &["whatsapp.com", "whatsapp.net"]),
    ("telegram", &["telegram.org"]),
    ("linkedin", &["linkedin.com"]),
    ("twitter", &["twitter.com"]),
    ("netflix", &["netflix.com", "netflix.net"]),
    ("dropbox", &["dropbox.com", "dropboxusercontent.com"]),
    ("docusign", &["docusign.com", "docusign.net"]),
    ("adobe", &["adobe.com", "adobelogin.com", "adobe.io"]),
    ("github", &["github.com", "github.io", "githubusercontent.com"]),
    ("chatgpt", &["chatgpt.com"]),
    ("openai", &["openai.com"]),
    ("coinbase", &["coinbase.com"]),
    ("binance", &["binance.com"]),
    ("metamask", &["metamask.io"]),
    ("fedex", &["fedex.com"]),
    ("aramex", &["aramex.com"]),
    ("booking", &["booking.com"]),
    ("anydesk", &["anydesk.com"]),
    ("teamviewer", &["teamviewer.com"]),
];

/// Words a fake sign-in page puts next to the brand.
const LURES: &[&str] = &[
    "login", "signin", "logon", "account", "secure", "security", "verify", "verification", "password", "billing", "invoice", "support", "update", "auth", "wallet",
    "confirm", "recovery", "unlock", "helpdesk", "webmail", "download", "id", "sso", "mfa", "otp",
];

/// Delivery networks whose names carry the customer's whole domain (`www.apple.com.edgekey.net`).
const CARRIERS: &[&str] = &[
    "edgekey.net", "edgesuite.net", "akadns.net", "akamai.net", "akamaiedge.net", "akamaized.net", "cloudfront.net", "trafficmanager.net", "azureedge.net", "azurefd.net",
    "fastly.net", "cloudflare.net", "nsatc.net", "2o7.net", "omtrdc.net", "awsglobalaccelerator.com",
];

/// Downloads that can run something, or hide what can.
const RISKY: &[&str] = &[
    "exe", "msi", "msix", "appx", "scr", "com", "dll", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "bat", "cmd", "lnk", "jar", "iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "gz",
    "cab", "docm", "xlsm", "xlsb", "pptm", "one",
];

/// tenant -> site -> first seen (unix seconds)
static SITES: LazyLock<RwLock<HashMap<String, HashMap<String, u64>>>> = LazyLock::new(Default::default);
/// (tenant, site, first seen) not stored yet
static UNSAVED: LazyLock<Mutex<Vec<(String, String, u64)>>> = LazyLock::new(Default::default);
type Visits = HashMap<(String, String), VecDeque<(u64, String)>>;
/// tenant and agent -> (when, site) of the new sites it opened
static VISITED: LazyLock<Mutex<Visits>> = LazyLock::new(Default::default);

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// The part of a name somebody registered: `example.com`, `example.co.uk`, and `user.workers.dev` on
/// platforms that give each user a name. None: not an internet site.
/// shortcut: country suffixes by a short list; a full public suffix list if one is missed
pub fn registered(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_lowercase();
    let l: Vec<&str> = n.split('.').collect();
    let last = *l.last()?;
    if l.len() < 2 || l.iter().any(|x| x.is_empty()) || !last.chars().any(char::is_alphabetic) || ["local", "lan", "arpa", "localhost", "internal", "home", "corp", "test"].contains(&last) {
        return None;
    }
    let two = l[l.len() - 2..].join(".");
    let wide = last.len() == 2 && ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"].contains(&l[l.len() - 2]);
    if !wide && !provigil_common::threat_intel::intel::USER_SITE_PLATFORMS.contains(&two.as_str()) {
        return Some(two);
    }
    (l.len() >= 3).then(|| l[l.len() - 3..].join("."))
}

fn under(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain).is_some_and(|p| p.is_empty() || p.ends_with('.'))
}

/// A label with the letters it imitates: digits, other alphabets' twins, `rn` for `m`.
fn skeleton(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| match c {
            '0' | 'о' | 'ο' | 'ö' | 'ó' | 'ò' | 'ô' => 'o',
            '1' | 'ӏ' | 'ł' => 'l',
            'і' | 'ı' | 'í' | 'ì' | 'ï' | 'ι' => 'i',
            '3' | 'е' | 'é' | 'è' | 'ê' | 'ë' | 'ε' => 'e',
            '4' | 'а' | 'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'α' => 'a',
            '5' | 'ѕ' | 'ś' | 'š' => 's',
            'р' | 'ρ' => 'p',
            'с' | 'ç' | 'ć' => 'c',
            'х' => 'x',
            'у' | 'ý' => 'y',
            'ո' | 'ñ' | 'ń' => 'n',
            'ú' | 'ù' | 'û' | 'ü' | 'υ' => 'u',
            'ɡ' | 'ğ' => 'g',
            'к' | 'κ' => 'k',
            'т' | 'τ' => 't',
            'м' => 'm',
            c => c,
        })
        .collect();
    t.replace("rn", "m").replace("vv", "w")
}

/// One letter added, left out, changed or swapped with its neighbour.
fn one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let (x, y) = (&a[start..], &b[start..]);
    match (x.len(), y.len()) {
        (m, n) if m == n && m > 0 => x[1..] == y[1..] || (m > 1 && x[0] == y[1] && x[1] == y[0] && x[2..] == y[2..]),
        (m, n) if m == n + 1 => x[1..] == *y,
        (m, n) if m + 1 == n => *x == y[1..],
        _ => false,
    }
}

/// Whether a label has the brand's name next to a sign-in word (`brand-login`, `loginbrand`).
fn with_lure(label: &str, brand: &str) -> bool {
    let lure = |w: &str| LURES.iter().any(|x| w == *x || (x.len() >= 4 && w.starts_with(x)));
    let words: Vec<&str> = label.split('-').collect();
    words.iter().enumerate().any(|(i, w)| {
        if LURES.iter().any(|x| x.len() >= 4 && w.strip_prefix(x) == Some(brand)) {
            return true;
        }
        match w.strip_prefix(brand) {
            Some("") => words.iter().enumerate().any(|(j, o)| j != i && lure(o)),
            Some(rest) => lure(rest),
            None => false,
        }
    })
}

fn brands_own(host: &str) -> bool {
    BRANDS.iter().any(|(_, d)| d.iter().any(|d| under(host, d)))
}

/// What a site imitates and how, in words; None: nothing. `own` = the organisation's own sites and
/// those it trusts: never look-alikes, and imitated like the brands.
pub fn lookalike(host: &str, own: &[String]) -> Option<(String, &'static str)> {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    let domain = registered(&host)?;
    if own.iter().any(|o| under(&host, o)) || brands_own(&host) {
        return None;
    }
    let own: Vec<(&str, [&str; 1])> = own.iter().filter_map(|o| Some((o.split('.').next().filter(|w| w.len() >= 5)?, [o.as_str()]))).collect();
    let brands: Vec<(&str, &[&str])> = BRANDS.iter().copied().chain(own.iter().map(|(w, d)| (*w, d.as_slice()))).collect();
    if !CARRIERS.contains(&domain.as_str()) {
        let front = format!(".{}.", host.strip_suffix(&domain).unwrap_or("").trim_end_matches('.'));
        if let Some((b, _)) = brands.iter().find(|(_, d)| d.iter().any(|d| front.contains(&format!(".{d}.")))) {
            return Some((b.to_string(), "its address in front of another domain"));
        }
    }
    let raw = domain.split('.').next().unwrap_or("");
    let label = if raw.starts_with("xn--") { idna::domain_to_unicode(raw).0 } else { raw.to_string() };
    let plain = skeleton(&label);
    let country = domain.rsplit('.').next().is_some_and(|t| t.len() == 2);
    for (b, _) in &brands {
        if label == *b {
            // google.de, amazon.co.jp: the brands' own country sites
            if country {
                return None;
            }
            return Some((b.to_string(), "its name under another ending"));
        }
        if plain == *b {
            return Some((b.to_string(), "changed letters"));
        }
        if b.len() >= 6 && plain.chars().next() == b.chars().next() && one_edit(&plain, b) {
            return Some((b.to_string(), "one letter different"));
        }
        if with_lure(&label, b) || with_lure(&plain, b) {
            return Some((b.to_string(), "its name with a sign-in word"));
        }
    }
    None
}

/// Notes that `agent` opened a site.
pub fn saw(tenant: &str, agent: &str, name: &str) {
    saw_at(tenant, agent, name, now())
}

fn saw_at(tenant: &str, agent: &str, name: &str, at: u64) {
    let Some(d) = registered(name) else { return };
    let known = SITES.read().unwrap().get(tenant).and_then(|m| m.get(&d)).copied();
    if known.is_none() {
        let mut all = SITES.write().unwrap();
        let m = all.entry(tenant.to_string()).or_default();
        if m.len() >= MAX_SITES {
            return;
        }
        if m.insert(d.clone(), at).is_none() {
            UNSAVED.lock().unwrap().push((tenant.to_string(), d.clone(), at));
        }
    }
    if at.saturating_sub(known.unwrap_or(at)) < DAY {
        let mut v = VISITED.lock().unwrap();
        let q = v.entry((tenant.to_string(), agent.to_string())).or_default();
        q.retain(|(t, n)| at.saturating_sub(*t) < JUST_VISITED && *n != d);
        q.push_back((at, d));
        if q.len() > 50 {
            q.pop_front();
        }
    }
}

/// First seen by the organisation within `within` seconds; with `learned`, only once its usual
/// sites are known.
fn new_within(tenant: &str, domain: &str, within: u64, at: u64, learned: bool) -> bool {
    let all = SITES.read().unwrap();
    let Some(m) = all.get(tenant) else { return false };
    m.get(domain).is_some_and(|t| at.saturating_sub(*t) < within) && (!learned || m.values().any(|t| at.saturating_sub(*t) >= LEARNING))
}

/// What was found: alert rule, level, text, and the site or file it is about.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub rule: u32,
    pub level: u8,
    pub text: String,
    pub target: String,
}

/// A visited site's finding (call `saw` first).
pub fn visit(tenant: &str, name: &str, own: &[String]) -> Option<Found> {
    let d = registered(name)?;
    if !new_within(tenant, &d, RECENT, now(), false) {
        return None;
    }
    let (brand, how) = lookalike(name, own)?;
    Some(Found { rule: RULE_LOOKALIKE, level: 10, text: format!("Website imitating {brand} visited: {name} ({how})"), target: d })
}

/// The site, when it was first seen just now: its registration date is worth asking for.
pub fn first_time(tenant: &str, name: &str, own: &[String]) -> Option<String> {
    let d = registered(name).filter(|d| !own.iter().any(|o| under(d, o)))?;
    new_within(tenant, &d, 120, now(), true).then_some(d)
}

/// The host of an address in a download's mark (`HostUrl=https://...`).
fn marked(contents: &str, key: &str) -> Option<String> {
    let url = contents.split(key).nth(1)?.split_whitespace().next()?;
    let host = url.split("://").nth(1)?.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// A download's finding: `file` and `contents` of the mark a browser wrote (Sysmon 15).
pub fn download(tenant: &str, agent: &str, file: &str, contents: &str, own: &[String]) -> Option<Found> {
    let path = file.strip_suffix(":Zone.Identifier")?;
    let name = path.rsplit(['\\', '/']).next()?;
    let ext = name.rsplit_once('.')?.1.to_lowercase();
    if !RISKY.contains(&ext.as_str()) {
        return None;
    }
    let at = now();
    let mut hosts: Vec<String> = ["HostUrl=", "ReferrerUrl="].iter().filter_map(|k| marked(contents, k)).collect();
    let stated = !hosts.is_empty();
    for h in &hosts {
        saw_at(tenant, agent, h, at);
    }
    if !stated {
        let v = VISITED.lock().unwrap();
        hosts = v.get(&(tenant.to_string(), agent.to_string())).into_iter().flatten().filter(|(t, _)| at.saturating_sub(*t) < JUST_VISITED).map(|(_, n)| n.clone()).collect();
    }
    hosts.retain(|h| !own.iter().any(|o| under(h, o)));
    let found = |h: &String| {
        if let Some((site, feed)) = crate::intel::bad_site(h) {
            return Some((site, 12, format!("a known bad website ({feed})")));
        }
        let d = registered(h)?;
        if let Some((b, _)) = lookalike(h, own).filter(|_| new_within(tenant, &d, RECENT, at, false)) {
            return Some((d, 12, format!("a website imitating {b}")));
        }
        // a brand's own site is not news; Sysmon leaves some out (microsoft.com), so they are never learned
        (!brands_own(h) && new_within(tenant, &d, DAY, at, true)).then(|| (d, 10, "a website new to the organisation".to_string()))
    };
    let (site, level, why) = hosts.iter().filter_map(found).max_by_key(|f| f.1)?;
    let from = if stated { "downloaded from" } else { "downloaded just after visiting" };
    Some(Found { rule: RULE_DOWNLOAD, level, text: format!("{name} {from} {why}: {site}"), target: format!("{name} from {site}") })
}

// ── the registration date (only with the rule's `domain_age` on) ──

struct Ask {
    tenant: String,
    domain: String,
    alert: siem_core::Alert,
}

static ASK: OnceLock<tokio::sync::mpsc::Sender<Ask>> = OnceLock::new();

/// Has the domain's age looked up; `alert` is raised, with the age added, when it is young.
pub fn ask_age(tenant: &str, domain: String, alert: siem_core::Alert) {
    if let Some(tx) = ASK.get() {
        // full: more new sites than can be asked for; the rest go unasked
        let _ = tx.try_send(Ask { tenant: tenant.into(), domain, alert });
    }
}

fn registration(v: &Value) -> Option<u64> {
    let e = v["events"].as_array()?.iter().find(|e| e["eventAction"] == "registration")?;
    chrono::DateTime::parse_from_rfc3339(e["eventDate"].as_str()?).ok().map(|t| t.timestamp().max(0) as u64)
}

async fn ages(state: AppState, mut rx: tokio::sync::mpsc::Receiver<Ask>) {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(15)).build().unwrap_or_default();
    let mut asked: HashMap<String, Option<u64>> = HashMap::new();
    while let Some(mut q) = rx.recv().await {
        if asked.len() > 50_000 {
            asked.clear();
        }
        let when = match asked.get(&q.domain) {
            Some(w) => *w,
            None => {
                // a public service: asked slowly
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let w = match http.get(format!("https://rdap.org/domain/{}", q.domain)).send().await {
                    Ok(r) if r.status().is_success() => r.json::<Value>().await.ok().as_ref().and_then(registration),
                    // some country endings have no such service
                    Ok(_) => None,
                    Err(e) => {
                        tracing::warn!("registration date of a new site not read: {}", e.without_url());
                        continue;
                    }
                };
                asked.insert(q.domain.clone(), w);
                w
            }
        };
        let Some(days) = when.map(|w| now().saturating_sub(w) / DAY).filter(|d| *d < 30) else { continue };
        q.alert.rule.description = format!("{} (registered {days} days ago)", q.alert.rule.description);
        crate::record_alert(&state, &q.tenant, q.alert).await;
    }
}

// ── storage ──

#[derive(clickhouse::Row, serde::Serialize, serde::Deserialize)]
struct Row {
    domain: String,
    first_seen: u64,
}

/// The names in the stored Sysmon lookups, with the time of each one's first.
const HISTORY: &str = r#"SELECT extract(message, '"queryName":"([^"]+)"') AS domain, intDiv(min(timestamp), 1000) AS first_seen FROM siem_events WHERE message LIKE '%"queryName":%' AND domain != '' GROUP BY domain SETTINGS max_threads = 2"#;

async fn load(state: &AppState, tenant: &str) -> Result<(), clickhouse::error::Error> {
    let db = state.db.tenant_client(tenant);
    let mut rows: Vec<Row> = db.query("SELECT domain, min(siem_sites_seen.first_seen) AS first_seen FROM siem_sites_seen GROUP BY domain").fetch_all().await?;
    let empty = rows.is_empty();
    if empty {
        let mut m: HashMap<String, u64> = HashMap::new();
        for r in db.query(HISTORY).fetch_all::<Row>().await? {
            if let Some(d) = registered(&r.domain) {
                m.entry(d).and_modify(|t| *t = r.first_seen.min(*t)).or_insert(r.first_seen);
            }
        }
        rows = m.into_iter().map(|(domain, first_seen)| Row { domain, first_seen }).collect();
        tracing::info!("{} sites learned from the stored events of {tenant}", rows.len());
    }
    let mut new = Vec::new();
    {
        let mut all = SITES.write().unwrap();
        let m = all.entry(tenant.to_string()).or_default();
        for r in rows {
            // seen since the start too: the earlier time holds
            let t = m.entry(r.domain.clone()).or_insert(r.first_seen);
            *t = r.first_seen.min(*t);
            if empty {
                new.push((tenant.to_string(), r.domain, r.first_seen));
            }
        }
    }
    UNSAVED.lock().unwrap().extend(new);
    Ok(())
}

async fn save(state: &AppState) {
    let rows = std::mem::take(&mut *UNSAVED.lock().unwrap());
    let mut by: HashMap<String, Vec<Row>> = HashMap::new();
    for (t, domain, first_seen) in rows {
        by.entry(t).or_default().push(Row { domain, first_seen });
    }
    for (t, rows) in by {
        let r = async {
            let mut ins = state.db.tenant_client(&t).insert::<Row>("siem_sites_seen")?;
            for r in &rows {
                ins.write(r).await?;
            }
            ins.end().await
        }
        .await;
        if let Err(e) = r {
            tracing::warn!("sites seen not stored, trying again: {e}");
            UNSAVED.lock().unwrap().extend(rows.into_iter().map(|r| (t.clone(), r.domain, r.first_seen)));
        }
    }
}

/// Loads each organisation's sites, then stores new ones every 30 seconds.
pub fn spawn(state: AppState) {
    let (tx, rx) = tokio::sync::mpsc::channel(500);
    let _ = ASK.set(tx);
    tokio::spawn(ages(state.clone(), rx));
    tokio::spawn(async move {
        let mut loaded: HashSet<String> = HashSet::new();
        loop {
            for t in crate::predictions::tenant_ids(&state) {
                if loaded.contains(&t) {
                    continue;
                }
                match load(&state, &t).await {
                    Ok(()) => drop(loaded.insert(t)),
                    Err(e) => tracing::warn!("sites seen of {t} not loaded, trying again: {e}"),
                }
            }
            save(&state).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_part() {
        for (n, want) in [("a.b.example.com.", Some("example.com")), ("www.shop.co.uk", Some("shop.co.uk")), ("x.evil.workers.dev", Some("evil.workers.dev")), ("workers.dev", None), ("printer.local", None), ("pc1", None), ("10.0.0.1", None)] {
            assert_eq!(registered(n).as_deref(), want, "{n}");
        }
    }

    #[test]
    fn imitations_and_real_ones() {
        let own = vec!["promatas.com".to_string(), "partner.org".to_string()];
        for (n, brand) in [
            ("micros0ft.com", "microsoft"),
            ("microsoft-account-security.example", "microsoft"),
            ("login.rnicrosoft.com", "microsoft"),
            ("g00gle.com", "google"),
            ("paypa1.com", "paypal"),
            ("paypall.net", "paypal"),
            ("amaz0n.de", "amazon"),
            ("app1e.com", "apple"),
            ("secure-apple.com", "apple"),
            ("loginmicrosoft.net", "microsoft"),
            ("microsoft.com.attacker.example", "microsoft"),
            ("office365-login.pages.dev", "office365"),
            ("xn--pple-43d.com", "apple"),
            ("microsoft.xyz", "microsoft"),
            ("pr0matas.com", "promatas"),
            ("promatas-login.com", "promatas"),
        ] {
            assert_eq!(lookalike(n, &own).map(|l| l.0).as_deref(), Some(brand), "{n}");
        }
        for n in [
            "login.microsoftonline.com", "www.google.co.in", "amazon.de", "fonts.googleapis.com", "lh3.googleusercontent.com", "www.apple.com.edgekey.net", "pineapple-support.com",
            "applebees.com", "promatas.com", "mail.promatas.com", "partner.org", "example.com", "github.githubassets.com", "microsoftedge.com", "designer.svc.cloud.microsoft",
            "www.paypalobjects.com",
        ] {
            assert_eq!(lookalike(n, &own), None, "{n}");
        }
    }

    /// Names one per line in the file `SITES_FILE`: prints what would be called an imitation.
    #[test]
    #[ignore]
    fn names_of_a_file() {
        for n in std::fs::read_to_string(std::env::var("SITES_FILE").unwrap()).unwrap().lines() {
            if let Some((b, how)) = lookalike(n, &[]) {
                println!("FOUND {n}: {b}, {how}");
            }
        }
    }

    #[test]
    fn downloads_from_new_sites() {
        let (t, at) = ("test_new_sites", now());
        let dl = |agent: &str, f: &str, c: &str| download(t, agent, &format!("C:\\Users\\x\\Downloads\\{f}:Zone.Identifier"), c, &["partner.org".into()]);
        // nothing learned yet: only an imitation counts
        assert_eq!(dl("1", "a.exe", "[ZoneTransfer]  ZoneId=3  HostUrl=https://early.example/a.exe"), None);
        assert_eq!(dl("1", "b.zip", "HostUrl=https://micros0ft.com/b.zip?token=1").map(|f| (f.level, f.text)), Some((12, "b.zip downloaded from a website imitating microsoft: micros0ft.com".into())));
        saw_at(t, "1", "www.known.example", at - 5 * DAY);
        let f = dl("1", "setup.exe", "[ZoneTransfer]  ZoneId=3  ReferrerUrl=https://www.known.example/  HostUrl=https://cdn.fresh.example:8443/s?x=1").unwrap();
        assert_eq!((f.rule, f.level, f.text.as_str()), (RULE_DOWNLOAD, 10, "setup.exe downloaded from a website new to the organisation: fresh.example"));
        assert_eq!(dl("1", "setup.exe", "HostUrl=https://www.known.example/s"), None, "a site in use");
        assert_eq!(dl("1", "paper.pdf", "HostUrl=https://other.example/"), None, "not a program");
        assert_eq!(dl("1", "x.exe", "HostUrl=https://dl.partner.org/"), None, "trusted");
        assert_eq!(dl("1", "win.iso", "HostUrl=https://software.download.prss.microsoft.com/win.iso"), None, "a brand's own");
        // a browser that does not write the address: the new site just opened on that computer
        saw_at(t, "2", "lure.example", at);
        assert_eq!(dl("2", "x.msi", "[ZoneTransfer]  ZoneId=3").unwrap().text, "x.msi downloaded just after visiting a website new to the organisation: lure.example");
        assert_eq!(dl("3", "x.msi", "[ZoneTransfer]  ZoneId=3"), None, "another computer");
    }

    #[test]
    fn registration_date() {
        let v = serde_json::json!({ "events": [{ "eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z" }, { "eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z" }] });
        assert_eq!(registration(&v), Some(1_796_083_200));
        assert_eq!(registration(&serde_json::json!({})), None);
    }
}
