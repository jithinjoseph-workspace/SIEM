use dashmap::DashSet;
use ipnetwork::IpNetwork;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, RwLock};

// Legitimate shared-hosting platforms that attackers abuse to stage payloads.
// Extracting the bare hostname from a URLhaus URL like
//   https://raw.githubusercontent.com/evil/repo/malware.exe
// would mark the entire platform as malicious — skip these.
const SHARED_HOSTING: &[&str] = &[
    "raw.githubusercontent.com", "githubusercontent.com",
    "github.com", "github.io",
    "gitlab.com", "bitbucket.org",
    "drive.google.com", "docs.google.com",
    "storage.googleapis.com", "googleapis.com",
    "blob.core.windows.net", "onedrive.live.com", "sharepoint.com",
    "pastebin.com", "paste.ee", "hastebin.com",
    "dropbox.com", "dl.dropboxusercontent.com",
    "amazonaws.com", "s3.amazonaws.com",
    "cloudflare.com",
    "discord.com", "discordapp.com", "cdn.discordapp.com",
    "t.me", "telegram.org",
    "mediafire.com", "sendspace.com", "transfer.sh",
    "google.com", "jsdelivr.net", "ibb.co", "catbox.moe", "dpaste.org",
];

/// Platforms that give every user a name of their own: `evil.workers.dev` is an indicator, the
/// platform's own name is not (it would mark every user's site).
pub const USER_SITE_PLATFORMS: &[&str] = &[
    "workers.dev", "pages.dev", "vercel.app", "netlify.app", "duckdns.org", "web.app", "firebaseapp.com",
    "ngrok.io", "ngrok-free.app", "herokuapp.com", "azurewebsites.net", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com",
];

pub fn is_shared_hosting(host: &str) -> bool {
    let h = host.to_lowercase();
    USER_SITE_PLATFORMS.contains(&h.as_str()) || SHARED_HOSTING.iter().any(|&s| h == s || h.ends_with(&format!(".{}", s)))
}

/// The platform's indicators (`ndr.threat_intel` and the watchlists) in memory, for checks on live
/// traffic. `load()` at start and periodically; all lookups are synchronous and lock-free (DashSet).
#[derive(Clone)]
pub struct ThreatIntel {
    pub malicious_ips:     Arc<DashSet<IpAddr>>,
    pub malicious_hashes:  Arc<DashSet<String>>,
    pub malicious_domains: Arc<DashSet<String>>,
    pub malicious_urls:    Arc<DashSet<String>>,
    pub malicious_ja3:     Arc<DashSet<String>>,
    /// Spamhaus DROP/EDROP — criminal-controlled CIDR blocks.
    /// Uses std::sync::RwLock (not tokio) so is_malicious_ip() stays synchronous.
    pub malicious_cidrs:   Arc<RwLock<Vec<IpNetwork>>>,
}

impl ThreatIntel {
    pub fn new() -> Self {
        Self {
            malicious_ips:     Arc::new(DashSet::new()),
            malicious_hashes:  Arc::new(DashSet::new()),
            malicious_domains: Arc::new(DashSet::new()),
            malicious_urls:    Arc::new(DashSet::new()),
            malicious_ja3:     Arc::new(DashSet::new()),
            malicious_cidrs:   Arc::new(RwLock::new(Vec::new())),
        }
    }

    // ── Loading ──────────────────────────────────────────────────────────────

    /// Takes over the unexpired indicators of `ndr.threat_intel` plus `watchlist` (type, value); what
    /// is in neither any more goes. An error leaves the current ones in use.
    pub async fn load(&self, ch: &clickhouse::Client, watchlist: &[(String, String)]) -> Result<usize, clickhouse::error::Error> {
        let rows = ch
            .query("SELECT DISTINCT ioc_type, ioc_value FROM ndr.threat_intel WHERE expires_at > now() AND ioc_type IN ('ip', 'domain', 'url', 'hash', 'ja3', 'cidr')")
            .fetch_all::<(String, String)>()
            .await?;
        self.replace(&rows, watchlist);
        Ok(rows.len() + watchlist.len())
    }

    fn replace(&self, rows: &[(String, String)], watchlist: &[(String, String)]) {
        let new = ThreatIntel::new();
        let mut cidrs = Vec::new();
        for (kind, value) in rows {
            let v = value.trim().to_lowercase();
            match kind.as_str() {
                "ip" => { if let Ok(ip) = v.parse() { new.malicious_ips.insert(ip); } }
                "cidr" => { if let Ok(net) = v.parse::<IpNetwork>() { cidrs.push(net); } }
                "ja3" => { new.malicious_ja3.insert(v); }
                "hash" => { new.malicious_hashes.insert(v); }
                "url" => { new.malicious_urls.insert(v); }
                "domain" if !is_shared_hosting(&v) => { new.malicious_domains.insert(v); }
                _ => {}
            }
        }
        for (kind, value) in watchlist {
            new.add_ioc(kind, value);
        }
        // new ones in first, then the gone ones out: never an empty list in between
        fn swap<T: Eq + std::hash::Hash + Clone>(old: &DashSet<T>, new: &DashSet<T>) {
            for v in new.iter() { old.insert(v.clone()); }
            old.retain(|v| new.contains(v));
        }
        swap(&self.malicious_ips, &new.malicious_ips);
        swap(&self.malicious_hashes, &new.malicious_hashes);
        swap(&self.malicious_domains, &new.malicious_domains);
        swap(&self.malicious_urls, &new.malicious_urls);
        swap(&self.malicious_ja3, &new.malicious_ja3);
        if let Ok(mut guard) = self.malicious_cidrs.write() { *guard = cidrs; }
    }

    // ── Counts ────────────────────────────────────────────────────────────────

    pub fn ip_count(&self)     -> usize { self.malicious_ips.len() }
    pub fn hash_count(&self)   -> usize { self.malicious_hashes.len() }
    pub fn domain_count(&self) -> usize { self.malicious_domains.len() }
    pub fn ja3_count(&self)    -> usize { self.malicious_ja3.len() }
    pub fn cidr_count(&self)   -> usize {
        self.malicious_cidrs.read().map(|v| v.len()).unwrap_or(0)
    }

    // ── Lookups ───────────────────────────────────────────────────────────────

    pub fn is_malicious_ip(&self, ip: &str) -> bool {
        let Ok(addr) = IpAddr::from_str(ip) else { return false };
        if never_an_indicator(addr) { return false; }
        if self.malicious_ips.contains(&addr) { return true; }
        if let Ok(cidrs) = self.malicious_cidrs.read() {
            if cidrs.iter().any(|net| net.contains(addr)) { return true; }
        }
        false
    }

    pub fn is_malicious_hash(&self, hash: &str) -> bool {
        self.malicious_hashes.contains(&hash.to_lowercase())
    }

    pub fn is_malicious_domain(&self, domain: &str) -> bool {
        let d = domain.to_lowercase();
        if self.malicious_domains.contains(&d) { return true; }
        // Also check parent domains — subdomain of a malicious domain is malicious
        let parts: Vec<&str> = d.split('.').collect();
        for i in 1..parts.len().saturating_sub(1) {
            let parent = parts[i..].join(".");
            if self.malicious_domains.contains(&parent) { return true; }
        }
        false
    }

    pub fn is_malicious_ja3(&self, hash: &str) -> bool {
        self.malicious_ja3.contains(&hash.to_lowercase())
    }

    // ── Manual IOC insertion (analyst watchlist / API push) ───────────────────

    pub fn add_ioc(&self, ioc_type: &str, value: &str) {
        match ioc_type {
            "ip" => {
                if let Ok(ip) = IpAddr::from_str(value) {
                    self.malicious_ips.insert(ip);
                }
            }
            "hash" | "md5" | "sha256" | "sha1" => {
                self.malicious_hashes.insert(value.to_lowercase());
            }
            "domain" | "hostname" => {
                self.malicious_domains.insert(value.to_lowercase());
            }
            "url" => {
                self.malicious_urls.insert(value.to_lowercase());
                if let Some(host) = extract_host(value) {
                    if let Ok(ip) = IpAddr::from_str(&host) {
                        self.malicious_ips.insert(ip);
                    } else if !is_shared_hosting(&host) {
                        self.malicious_domains.insert(host);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Public resolvers. Feeds list them by mistake, and every lookup from a client to one would be a
/// threat hit, so they are never an indicator on their own.
const PUBLIC_RESOLVERS: &[IpAddr] = &[
    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4)),
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
];

/// Addresses that are never an internet threat, whatever a feed says: multicast, broadcast,
/// private, loopback, link-local, and the public resolvers above.
pub fn never_an_indicator(addr: IpAddr) -> bool {
    if PUBLIC_RESOLVERS.contains(&addr) { return true; }
    match addr {
        IpAddr::V4(a) => a.is_multicast() || a.is_broadcast() || a.is_private()
            || a.is_loopback() || a.is_link_local() || a.is_unspecified(),
        IpAddr::V6(a) => a.is_multicast() || a.is_loopback() || a.is_unspecified(),
    }
}

fn extract_host(url: &str) -> Option<String> {
    let url = url.trim_start_matches("http://").trim_start_matches("https://");
    let host = url.split('/').next()?.split(':').next()?.to_lowercase().trim().to_string();
    if !host.is_empty() { Some(host) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_load_replaces_the_feeds_and_keeps_the_watchlist() {
        let ti = ThreatIntel::new();
        let r = |k: &str, v: &str| (k.to_string(), v.to_string());
        let watch = [r("ip", "192.0.2.9")];
        ti.replace(&[r("ip", "203.0.113.1"), r("domain", "Evil.Example"), r("domain", "raw.githubusercontent.com"), r("cidr", "198.51.100.0/24")], &watch);
        assert!(ti.is_malicious_ip("203.0.113.1") && ti.is_malicious_ip("198.51.100.7") && ti.is_malicious_ip("192.0.2.9"));
        assert!(ti.is_malicious_domain("www.evil.example") && !ti.is_malicious_domain("raw.githubusercontent.com"));
        ti.replace(&[r("ip", "203.0.113.2")], &watch);
        assert!(!ti.is_malicious_ip("203.0.113.1") && !ti.is_malicious_ip("198.51.100.7") && !ti.is_malicious_domain("evil.example"), "expired ones go");
        assert!(ti.is_malicious_ip("203.0.113.2") && ti.is_malicious_ip("192.0.2.9"));
    }

    #[test]
    fn resolvers_and_non_internet_addresses_are_never_indicators() {
        for ip in ["8.8.8.8", "8.8.4.4", "1.1.1.1", "224.0.0.251", "239.255.255.250", "192.168.1.76", "10.0.0.5", "255.255.255.255"] {
            assert!(never_an_indicator(IpAddr::from_str(ip).unwrap()), "{ip} must never be an indicator");
        }
        for ip in ["162.243.103.246", "208.95.112.1", "13.107.5.93"] {
            assert!(!never_an_indicator(IpAddr::from_str(ip).unwrap()), "{ip} is an ordinary public address");
        }
    }

    #[test]
    fn a_feed_entry_for_a_resolver_does_not_flag_it() {
        let ti = ThreatIntel::new();
        ti.malicious_ips.insert(IpAddr::from_str("8.8.8.8").unwrap());
        ti.malicious_ips.insert(IpAddr::from_str("162.243.103.246").unwrap());
        assert!(!ti.is_malicious_ip("8.8.8.8"));
        assert!(ti.is_malicious_ip("162.243.103.246"));
    }
}
