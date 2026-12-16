//! Endpoint control policies on the PC (specs/compliance-and-endpoint-policy.md part B): the
//! tenant's site and application rules arrive with the group settings (`endpoint_policies`, built
//! by the manager from its rules) and are applied here; program attempts are alerted by the manager
//! from the process events the agent already sends.
//!
//! Sites, both modes: every program has to use Windows' own name lookup, and its log is read for
//! names in the rules (`site_attempt` reports), whatever the browser, with or without Sysmon.
//! Private DNS is closed for all programs (the well-known servers' names in the hosts file, their
//! addresses in a firewall rule) and turned off by policy in the browsers that have one.
//!
//! Known bad websites (`bad_sites` rules): the same lookups compared with the threat intel list the
//! manager keeps (`BAD_SITES_FILE`, fetched every hour), so a page is caught when it is opened or
//! redirected to, before a download. Enforce puts the listed names in the hosts file too. The
//! rule's targets are its exceptions.
//!
//! Enforce mode:
//! - sites: the agent's own section of the hosts file (each domain and `www.`), so the name
//!   still gets looked up (and the attempt seen) but leads nowhere; `strict` rules also go in the
//!   browsers' own block lists (every sub-domain and path);
//! - applications by name: Windows starts this program instead (`--blocked <rule>`), which shows
//!   the tenant's message and exits; by name or SHA-256 when renamed: stopped within 2 seconds;
//! - safe search: forced in Edge and Chrome (Google, Bing, YouTube restricted).
//!
//! Every registry value the agent sets is recorded with what was there before
//! (`data/policy_state.json`) and put back when the rule goes. Every 10 minutes the rules are
//! applied again; a value or the hosts section changed by someone else is reported as tamper.
//! Reports go to the manager as `provigil_policy: {json}` lines.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const STATE_FILE: &str = "data/policy_state.json";
/// The known bad websites as the manager gave them, one name per line.
pub const BAD_SITES_FILE: &str = "shared/provigil-bad-sites.txt";
/// A rule in force needs the list (the fetch loop in lib.rs looks here).
pub static BAD_SITES_WANTED: AtomicBool = AtomicBool::new(false);
/// A new list was saved: apply now.
static BAD_SITES_NEW: AtomicBool = AtomicBool::new(false);
pub const MESSAGES_FILE: &str = "data/policy_messages.json";
const BEGIN: &str = "# BEGIN ProVigil endpoint policy (managed by the ProVigil agent; do not edit)";
const END: &str = "# END ProVigil endpoint policy";
const IFEO: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const EDGE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Edge";
const CHROME: &str = r"HKLM\SOFTWARE\Policies\Google\Chrome";
/// The browsers that read Chrome's policies, each under its own key.
const CHROMIUM: [&str; 5] = [EDGE, CHROME, r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave", r"HKLM\SOFTWARE\Policies\Vivaldi", r"HKLM\SOFTWARE\Policies\Chromium"];
const FIREFOX: &str = r"HKLM\SOFTWARE\Policies\Mozilla\Firefox";
/// First number of the agent's entries in the browsers' block lists (theirs stay below).
const LIST_BASE: usize = 9001;

/// Private DNS (DNS over HTTPS / TLS) servers browsers offer, by name and by address: with these
/// closed, a browser goes back to Windows' name lookup.
/// shortcut: the well-known ones only; a server someone runs themselves is not covered, until
/// the filtering DNS option exists.
const PRIVATE_DNS_NAMES: &[&str] = &[
    "dns.google", "cloudflare-dns.com", "chrome.cloudflare-dns.com", "mozilla.cloudflare-dns.com", "security.cloudflare-dns.com",
    "family.cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com",
    "doh.familyshield.opendns.com", "dns.nextdns.io", "chromium.dns.nextdns.io", "firefox.dns.nextdns.io", "dns.adguard-dns.com", "dns.adguard.com",
    "doh.cleanbrowsing.org", "freedns.controld.com", "dns.controld.com", "dns.mullvad.net", "doh.dns.sb",
];
const PRIVATE_DNS_ADDRESSES: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.10", "9.9.9.11", "149.112.112.112",
    "149.112.112.10", "149.112.112.11", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "104.16.248.249", "104.16.249.249",
    "162.159.61.3", "172.64.41.3", "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
];
#[cfg(windows)]
const FIREWALL_RULE: &str = "ProVigil private DNS";
/// Windows' log of finished name lookups (off by default).
#[cfg(windows)]
const DNS_LOG: &str = "Microsoft-Windows-DNS-Client/Operational";

/// The same list as the manager's (`provigil_agent_server::endpoint_policy::PROTECTED_APPS`),
/// checked again here: a rule never stops these.
const PROTECTED_APPS: &[&str] = &[
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "conhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "runtimebroker.exe", "spoolsv.exe", "fontdrvhost.exe", "logonui.exe", "userinit.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "msiexec.exe", "sc.exe", "reg.exe", "wevtutil.exe", "auditpol.exe", "secedit.exe", "netsh.exe",
    "provigil-agent.exe", "provigil-blocked.exe", "tamper-protect.exe", "disable-account.exe", "restart-agent.exe", "isolate-host.exe", "sysmon.exe", "sysmon64.exe",
];

/// A registry value the rules want.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Data {
    Sz(String),
    Dword(u32),
}

impl Data {
    /// As the registry reader gives it back.
    fn text(&self) -> String {
        match self {
            Data::Sz(s) => s.clone(),
            Data::Dword(n) => n.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegValue {
    pub key: String,
    pub name: String,
    pub data: Data,
}

/// What the rules ask of this PC.
#[derive(Debug, Default, PartialEq)]
pub struct Desired {
    /// hosts file names (domain and www.domain), sorted
    pub hosts: Vec<String>,
    pub values: Vec<RegValue>,
    /// enforced programs: lower-case file name -> rule id
    pub kill_names: BTreeMap<String, String>,
    /// enforced SHA-256 (lower-case hex) -> rule id
    pub kill_hashes: BTreeMap<String, String>,
    /// sites in either mode: (domain, rule id, mode), in the rules' order
    pub sites: Vec<(String, String, String)>,
    /// known bad websites rules: (rule id, mode, exceptions)
    pub bad_rules: Vec<(String, String, Vec<String>)>,
    /// the list they use (empty without such a rule)
    pub bad: HashSet<String>,
    /// a `new_sites` rule: every site opened is told to the manager, once a day
    pub new_sites: bool,
    /// rule id -> the message shown when blocked
    pub messages: BTreeMap<String, String>,
    /// of the rules, for the reports
    pub version: String,
}

impl Desired {
    /// Name lookups have to be seen: every program on Windows' own lookup, its log on.
    fn watches(&self) -> bool {
        !self.sites.is_empty() || !self.bad_rules.is_empty() || self.new_sites
    }
}

/// `name` is `domain` or under it.
fn under(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain).is_some_and(|p| p.is_empty() || p.ends_with('.'))
}

/// The names in the manager's list; a line that is not a plain domain name is left out (they end
/// up in the hosts file).
pub fn parse_bad_sites(text: &str) -> HashSet<String> {
    text.lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| l.len() <= 253 && l.contains('.') && !l.starts_with('.') && l.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .collect()
}

/// Keeps a fetched list and has it applied, when it is new.
pub fn save_bad_sites(bytes: &[u8]) -> Result<(), String> {
    if std::fs::read(BAD_SITES_FILE).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    let tmp = format!("{BAD_SITES_FILE}.tmp");
    std::fs::create_dir_all("shared").and_then(|_| std::fs::write(&tmp, bytes)).and_then(|_| std::fs::rename(&tmp, BAD_SITES_FILE)).map_err(|e| format!("{BAD_SITES_FILE}: {e}"))?;
    tracing::info!(bytes = bytes.len(), "Known bad websites updated from the manager");
    BAD_SITES_NEW.store(true, Ordering::Relaxed);
    Ok(())
}

fn rv(key: &str, name: &str, data: Data) -> RegValue {
    RegValue { key: key.into(), name: name.into(), data }
}

/// The hosts of the manager addresses: never blocked.
pub fn manager_hosts(urls: &[String]) -> Vec<String> {
    urls.iter()
        .filter_map(|u| {
            let rest = u.split("://").nth(1).unwrap_or(u);
            let host = rest.split(['/', '?']).next()?.rsplit_once(':').map_or(rest.split(['/', '?']).next()?, |(h, _)| h);
            Some(host.trim_matches(['[', ']']).to_ascii_lowercase())
        })
        .filter(|h| !h.is_empty())
        .collect()
}

/// The rules (as the group settings give them) turned into what to set; `blocker` = the command
/// Windows runs instead of a blocked program, `bad` = the known bad websites.
pub fn desired(rules: &[Value], blocker: &str, never: &[String], bad: &HashSet<String>) -> Desired {
    let mut d = Desired { version: hex(&Sha256::digest(Value::Array(rules.to_vec()).to_string().as_bytes())[..8]), ..Default::default() };
    let (mut hosts, mut strict) = (BTreeSet::new(), BTreeSet::new());
    let mut safe_search = false;
    let mut ifeo: BTreeMap<String, String> = BTreeMap::new();
    for r in rules {
        let (id, kind, enforce) = (r["id"].as_str().unwrap_or_default(), r["kind"].as_str().unwrap_or_default(), r["mode"] == "enforce");
        let targets = r["targets"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|t| t.trim().to_ascii_lowercase());
        match kind {
            "site" => {
                for t in targets {
                    // the manager's own address can never be blocked, whatever the rule says
                    if never.iter().any(|h| *h == t || h.ends_with(&format!(".{t}"))) || !t.contains('.') {
                        continue;
                    }
                    d.sites.push((t.clone(), id.to_string(), r["mode"].as_str().unwrap_or_default().to_string()));
                    if !enforce {
                        continue;
                    }
                    hosts.insert(t.clone());
                    hosts.insert(format!("www.{t}"));
                    if r["strict"] == true {
                        strict.insert(t);
                    }
                }
            }
            "app" if enforce => {
                d.messages.insert(id.to_string(), r["message"].as_str().unwrap_or_default().to_string());
                for t in targets {
                    if let Some(h) = t.strip_prefix("sha256:") {
                        d.kill_hashes.insert(h.to_string(), id.to_string());
                    } else if !PROTECTED_APPS.contains(&t.as_str()) && !t.contains(['\\', '/']) {
                        d.kill_names.insert(t.clone(), id.to_string());
                        ifeo.entry(t).or_insert_with(|| id.to_string());
                    }
                }
            }
            "bad_sites" => d.bad_rules.push((id.to_string(), r["mode"].as_str().unwrap_or_default().to_string(), targets.collect())),
            "new_sites" => d.new_sites = true,
            "safe_search" => safe_search = true,
            _ => {}
        }
    }
    if !d.bad_rules.is_empty() {
        // the manager's own address can never be blocked, whatever a feed says
        d.bad = bad.iter().filter(|b| !never.iter().any(|h| under(h, b))).cloned().collect();
        for (_, _, except) in d.bad_rules.iter().filter(|r| r.1 == "enforce") {
            for b in d.bad.iter().filter(|b| !except.iter().any(|e| under(b, e))) {
                hosts.insert(b.clone());
                let www = format!("www.{b}");
                if !b.starts_with("www.") && !except.contains(&www) {
                    hosts.insert(www);
                }
            }
        }
    }
    if d.watches() {
        hosts.extend(PRIVATE_DNS_NAMES.iter().filter(|n| !never.iter().any(|h| h == *n)).map(|n| n.to_string()));
        for b in CHROMIUM {
            d.values.push(rv(b, "DnsOverHttpsMode", Data::Sz("off".into())));
            d.values.push(rv(b, "BuiltInDnsClientEnabled", Data::Dword(0)));
        }
        d.values.push(rv(&format!(r"{FIREFOX}\DNSOverHTTPS"), "Enabled", Data::Dword(0)));
        d.values.push(rv(&format!(r"{FIREFOX}\DNSOverHTTPS"), "Locked", Data::Dword(1)));
    }
    for (i, t) in strict.iter().enumerate() {
        let n = (LIST_BASE + i).to_string();
        for b in CHROMIUM {
            d.values.push(rv(&format!(r"{b}\URLBlocklist"), &n, Data::Sz(t.clone())));
        }
        d.values.push(rv(&format!(r"{FIREFOX}\WebsiteFilter\Block"), &n, Data::Sz(format!("*://*.{t}/*"))));
    }
    d.hosts = hosts.into_iter().collect();
    if safe_search {
        for b in CHROMIUM {
            d.values.push(rv(b, "ForceGoogleSafeSearch", Data::Dword(1)));
            d.values.push(rv(b, "ForceYouTubeRestrict", Data::Dword(1)));
        }
        d.values.push(rv(EDGE, "ForceBingSafeSearch", Data::Dword(1)));
    }
    for (name, id) in ifeo {
        d.values.push(rv(&format!(r"{IFEO}\{name}"), "Debugger", Data::Sz(format!("{blocker} {id}"))));
    }
    d
}

/// The site rule a looked-up name falls under: the first blocking one, else the first.
pub fn site_hit<'a>(d: &'a Desired, name: &str) -> Option<&'a (String, String, String)> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let hit = |s: &&(String, String, String)| n == s.0 || n.strip_suffix(s.0.as_str()).is_some_and(|p| p.ends_with('.'));
    d.sites.iter().filter(hit).find(|s| s.2 == "enforce").or_else(|| d.sites.iter().find(hit))
}

/// The known bad website a looked-up name falls under (itself, or a listed domain above it):
/// (listed name, rule id, mode). The mode is "enforce" only when this name is blocked: the hosts
/// file has a site and its `www.`, not its other sub-domains.
pub fn bad_site_hit(d: &Desired, name: &str) -> Option<(String, String, String)> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut at = n.as_str();
    while !d.bad.contains(at) {
        at = at.split_once('.')?.1;
    }
    let on = |r: &&(String, String, Vec<String>)| !r.2.iter().any(|e| under(&n, e));
    let (id, mode, _) = d.bad_rules.iter().filter(on).find(|r| r.1 == "enforce").or_else(|| d.bad_rules.iter().find(on))?;
    let blocked = mode == "enforce" && d.hosts.binary_search(&n).is_ok();
    Some((at.to_string(), id.clone(), if blocked { "enforce" } else { "monitor" }.into()))
}

/// The site a name is about, for telling it once: its last two labels, three under endings like
/// `co.uk` or `workers.dev`. None: a local name.
/// shortcut: a third label is also kept under other short domains, which only tells a site more often
#[cfg_attr(not(windows), allow(dead_code))]
fn site_key(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let l: Vec<&str> = n.split('.').collect();
    if l.len() < 2 || ["local", "lan", "arpa", "localhost", "internal"].contains(l.last()?) || n.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let take = if l[l.len() - 2].len() <= 3 || ["workers.dev", "pages.dev", "vercel.app", "netlify.app", "duckdns.org"].iter().any(|p| n.ends_with(p)) { 3 } else { 2 };
    Some(l[l.len().saturating_sub(take)..].join("."))
}

/// The private DNS addresses to close, comma separated, without those Windows itself is set to
/// use (closing them would stop every name lookup): `windows_doh` = `reg query /s` of its
/// per-network settings, which has one key per server in use.
#[cfg_attr(not(windows), allow(dead_code))]
fn private_dns_to_close(windows_doh: &str) -> String {
    let used: Vec<std::net::IpAddr> = windows_doh.lines().filter_map(|l| l.trim().rsplit('\\').next()?.parse().ok()).collect();
    PRIVATE_DNS_ADDRESSES.iter().filter(|a| !a.parse().is_ok_and(|a| used.contains(&a))).copied().collect::<Vec<_>>().join(",")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The agent's section of a hosts file (`None`: not there).
pub fn section(text: &str) -> Option<String> {
    let start = text.find(BEGIN)?;
    let end = text[start..].find(END).map(|e| start + e + END.len())?;
    Some(text[start..end].to_string())
}

fn section_for(names: &[String]) -> String {
    let mut s = String::from(BEGIN);
    for n in names {
        s.push_str(&format!("\r\n0.0.0.0 {n}\r\n:: {n}"));
    }
    s.push_str("\r\n");
    s.push_str(END);
    s
}

/// The hosts file with the agent's section set to `names` (removed when empty); the rest is kept.
pub fn hosts_with(text: &str, names: &[String]) -> String {
    let mut rest = text.to_string();
    if let Some(old) = section(text) {
        rest = rest.replacen(&old, "", 1);
        rest = rest.replace("\r\n\r\n\r\n", "\r\n\r\n");
    }
    let rest = rest.trim_end().to_string();
    if names.is_empty() {
        return if rest.is_empty() { String::new() } else { format!("{rest}\r\n") };
    }
    format!("{}{}\r\n", if rest.is_empty() { String::new() } else { format!("{rest}\r\n\r\n") }, section_for(names))
}

/// A value the agent set, and what was there before.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Owned {
    pub key: String,
    pub name: String,
    /// the data the agent set (as read back)
    pub set: String,
    /// what was there before; None: nothing
    pub before: Option<String>,
    /// DWORD (restored as one) or text
    pub dword: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub owned: Vec<Owned>,
    /// the hosts section as last written ("" when none)
    #[serde(default)]
    pub hosts: String,
    /// the private DNS addresses closed in the firewall ("" when none)
    #[serde(default)]
    pub private_dns: String,
    /// the agent turned Windows' name lookup log on
    #[serde(default)]
    pub dns_log: bool,
}

impl State {
    /// Nothing of the agent's is left on the PC.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn empty(&self) -> bool {
        self.owned.is_empty() && self.hosts.is_empty() && self.private_dns.is_empty() && !self.dns_log
    }
    pub fn load(p: &Path) -> State {
        std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    #[cfg_attr(not(windows), allow(dead_code))] // Windows code uses it
    fn save(&self, p: &Path) -> Result<(), String> {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let text = serde_json::to_vec_pretty(self).unwrap_or_default();
        // with the known bad websites this is a large file: not written again every pass
        if std::fs::read(p).ok().as_deref() == Some(text.as_slice()) {
            return Ok(());
        }
        std::fs::write(p, text).map_err(|e| format!("{}: {e}", p.display()))
    }
}

/// The PC: the registry, the hosts file. A fake one in the tests.
pub trait Pc {
    fn get(&self, key: &str, name: &str) -> Option<String>;
    fn set(&mut self, v: &RegValue) -> Result<(), String>;
    fn restore(&mut self, key: &str, name: &str, before: Option<&str>, dword: bool) -> Result<(), String>;
    fn hosts(&self) -> Result<String, String>;
    fn write_hosts(&mut self, text: &str) -> Result<(), String>;
    /// The private DNS addresses that can be closed here, comma separated.
    fn private_dns(&self) -> String;
    /// The firewall rule that closes them is there.
    fn private_dns_closed(&self) -> bool;
    /// Closes these addresses to every program ("": opens them again).
    fn close_private_dns(&mut self, addresses: &str) -> Result<(), String>;
    /// Windows' name lookup log is on.
    fn dns_log(&self) -> bool;
    fn set_dns_log(&mut self, on: bool) -> Result<(), String>;
    /// Policy values changed: tell the programs that read them (browsers reload their policies
    /// only when Windows announces a change).
    fn policies_changed(&mut self) {}
}

/// The outcome of one pass: what someone else changed, and whether every step held.
#[derive(Debug, Default)]
pub struct Outcome {
    pub tampered: Vec<String>,
    pub error: Option<String>,
    /// a supporting step that did not work; the rules themselves are applied
    pub note: String,
}

/// Brings the PC to `d`: sets what is missing, puts back what is no longer wanted, notes what was
/// changed by someone else since the last pass. Continues past a failed step and reports the first.
pub fn apply(pc: &mut dyn Pc, d: &Desired, st: &mut State) -> Outcome {
    let mut out = Outcome::default();
    let mut policy_changed = false;
    let fail = |e: String, out: &mut Outcome| {
        if out.error.is_none() {
            out.error = Some(e);
        }
    };
    let wanted: HashMap<(String, String), &RegValue> = d.values.iter().map(|v| ((v.key.to_ascii_lowercase(), v.name.to_ascii_lowercase()), v)).collect();
    // values no longer wanted: back to what was there
    let mut keep = Vec::new();
    for o in std::mem::take(&mut st.owned) {
        if wanted.contains_key(&(o.key.to_ascii_lowercase(), o.name.to_ascii_lowercase())) {
            keep.push(o);
        } else if let Err(e) = pc.restore(&o.key, &o.name, o.before.as_deref(), o.dword) {
            fail(format!("{}\\{}: {e}", o.key, o.name), &mut out);
            keep.push(o);
        } else {
            policy_changed |= o.key.to_ascii_lowercase().contains("\\policies\\");
        }
    }
    st.owned = keep;
    for v in &d.values {
        let want = v.data.text();
        let now = pc.get(&v.key, &v.name);
        let mine = st.owned.iter().position(|o| o.key.eq_ignore_ascii_case(&v.key) && o.name.eq_ignore_ascii_case(&v.name));
        if now.as_deref() == Some(want.as_str()) {
            if mine.is_none() {
                // already so (set by the organisation): nothing to restore later
                st.owned.push(Owned { key: v.key.clone(), name: v.name.clone(), set: want, before: now, dword: matches!(v.data, Data::Dword(_)) });
            }
            continue;
        }
        match mine {
            Some(i) if st.owned[i].set == want => out.tampered.push(format!("{}\\{} changed to {}", v.key, v.name, now.as_deref().unwrap_or("(removed)"))),
            Some(i) => st.owned[i].set = want.clone(),
            None => st.owned.push(Owned { key: v.key.clone(), name: v.name.clone(), set: want.clone(), before: now, dword: matches!(v.data, Data::Dword(_)) }),
        }
        match pc.set(v) {
            Ok(()) => policy_changed |= v.key.to_ascii_lowercase().contains("\\policies\\"),
            Err(e) => fail(format!("{}\\{}: {e}", v.key, v.name), &mut out),
        }
    }
    if policy_changed {
        pc.policies_changed();
    }
    match pc.hosts() {
        Ok(text) => {
            let now = section(&text).unwrap_or_default();
            let want = if d.hosts.is_empty() { String::new() } else { section_for(&d.hosts) };
            if now != want {
                if !st.hosts.is_empty() && now != st.hosts {
                    out.tampered.push(if now.is_empty() { "the hosts file section was removed".into() } else { "the hosts file section was edited".into() });
                }
                match pc.write_hosts(&hosts_with(&text, &d.hosts)) {
                    Ok(()) => st.hosts = want,
                    Err(e) => fail(format!("hosts file: {e}"), &mut out),
                }
            } else {
                st.hosts = want;
            }
        }
        Err(e) => fail(format!("hosts file: {e}"), &mut out),
    }
    let watch = d.watches();
    let want = if watch { pc.private_dns() } else { String::new() };
    let removed = !st.private_dns.is_empty() && !pc.private_dns_closed();
    if removed && watch {
        out.tampered.push("the private DNS firewall rule was removed".into());
    }
    if removed || want != st.private_dns {
        match pc.close_private_dns(&want) {
            Ok(()) => st.private_dns = want,
            Err(e) => out.note = format!("private DNS not closed in the Windows firewall: {e}"),
        }
    }
    let on = pc.dns_log();
    if watch != on && (watch || st.dns_log) {
        match pc.set_dns_log(watch) {
            Ok(()) => st.dns_log = watch,
            Err(e) => out.note = format!("Windows name lookup log: {e}"),
        }
    } else if !watch {
        st.dns_log = false;
    }
    out
}

/// The report line the manager reads.
pub fn report(kind: &str, version: &str, detail: &str) -> String {
    let field = if kind == "tamper" { "what" } else { "error" };
    format!("provigil_policy: {}", json!({ "kind": kind, "version": version, field: detail }))
}

/// The process of a running program to stop, with the rule.
pub fn to_stop<'a>(d: &'a Desired, path: &str, sha256: impl FnOnce() -> Option<String>) -> Option<&'a str> {
    let file = path.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase();
    if PROTECTED_APPS.contains(&file.as_str()) {
        return None;
    }
    if let Some(id) = d.kill_names.get(&file) {
        return Some(id);
    }
    if d.kill_hashes.is_empty() {
        return None;
    }
    sha256().and_then(|h| d.kill_hashes.get(&h.to_ascii_lowercase())).map(String::as_str)
}

/// Run in a blocked program's place: `provigil-agent.exe --blocked <rule> <program> [args]`.
/// Shows the tenant's message and ends; the manager alerts on this start.
pub fn blocked(args: &[String]) -> i32 {
    let rule = args.get(2).cloned().unwrap_or_default();
    let program = args.get(3).map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()).unwrap_or_default();
    let dir = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)).unwrap_or_default();
    let messages: BTreeMap<String, String> = std::fs::read_to_string(dir.join(MESSAGES_FILE)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let mut text = messages.get(&rule).cloned().filter(|m| !m.trim().is_empty()).unwrap_or_else(|| "This application is blocked by your organisation's policy.".into());
    if !program.is_empty() {
        text = format!("{program}\n\n{text}");
    }
    show(&text);
    1
}

#[cfg(windows)]
fn show(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    unsafe { MessageBoxW(std::ptr::null_mut(), w(text).as_ptr(), w("Blocked by ProVigil").as_ptr(), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND) };
}

#[cfg(not(windows))]
fn show(text: &str) {
    eprintln!("{text}");
}

/// Applies the rules now and every 10 minutes, and stops enforced programs every 2 seconds,
/// until the collection loops stop (new settings start it again with the new rules).
#[cfg(windows)]
pub async fn run(rules: Vec<Value>, never: Vec<String>, buffer: std::sync::Arc<crate::buffer::EventBuffer>, agent_id: String, agent_name: String) {
    use std::time::{Duration, SystemTime};
    let state_path = PathBuf::from(STATE_FILE);
    // nothing asked, nothing ever set: nothing to do
    if rules.is_empty() && !state_path.exists() {
        return;
    }
    let blocker = std::env::current_exe().map(|e| format!("\"{}\" --blocked", e.display())).unwrap_or_default();
    let wanted = rules.iter().any(|r| r["kind"] == "bad_sites");
    BAD_SITES_WANTED.store(wanted, Ordering::Relaxed);
    let read = || {
        let bad = if wanted { parse_bad_sites(&std::fs::read_to_string(BAD_SITES_FILE).unwrap_or_default()) } else { HashSet::new() };
        std::sync::Arc::new(desired(&rules, &blocker, &never, &bad))
    };
    BAD_SITES_NEW.store(false, Ordering::Relaxed);
    let mut d = read();
    // what the lookup watcher compares with: replaced when a new list arrives
    let current = std::sync::Arc::new(std::sync::RwLock::new(d.clone()));
    let send = |line: String| {
        buffer.push(json!({
            "event_type": "ar_log",
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "agent": { "id": &agent_id, "name": &agent_name },
            "location": "provigil-policy",
            "log": line,
        }));
    };
    if let Err(e) = std::fs::create_dir_all("data").and_then(|_| std::fs::write(MESSAGES_FILE, serde_json::to_vec_pretty(&d.messages).unwrap_or_default())) {
        tracing::warn!(error = %e, "Endpoint policy messages not saved");
    }
    let watcher = d.watches().then(|| {
        let (d, buffer, agent) = (current.clone(), buffer.clone(), json!({ "id": &agent_id, "name": &agent_name }));
        tokio::task::spawn_blocking(move || lookups::watch(&d, &buffer, &agent))
    });
    let stopping = !d.kill_names.is_empty() || !d.kill_hashes.is_empty();
    let mut sys = sysinfo::System::new();
    let mut hashes: HashMap<PathBuf, (u64, Option<SystemTime>, Option<String>)> = HashMap::new();
    let mut tick: u32 = 0;
    while crate::collecting() {
        let new_list = BAD_SITES_NEW.swap(false, Ordering::Relaxed);
        if new_list {
            d = read();
            *current.write().unwrap_or_else(|e| e.into_inner()) = d.clone();
        }
        if tick % 300 == 0 || new_list {
            let (dd, sp) = (d.clone(), state_path.clone());
            let out = crate::blocking("endpoint policy", move || {
                let mut st = State::load(&sp);
                let o = apply(&mut Windows::new(), &dd, &mut st);
                let saved = st.save(&sp);
                (o, saved, st.empty())
            })
            .await;
            if let Ok((o, saved, empty)) = out {
                for t in &o.tampered {
                    tracing::warn!(what = %t, "Endpoint policy changed on this computer; put back");
                    send(report("tamper", &d.version, t));
                }
                match o.error.or(saved.err()) {
                    Some(e) => {
                        tracing::warn!(error = %e, "Endpoint policy not fully applied");
                        send(report("apply_failed", &d.version, &e));
                    }
                    None => {
                        if tick == 0 {
                            tracing::info!(rules = rules.len(), version = %d.version, "Endpoint policy applied");
                        }
                        if !o.note.is_empty() {
                            tracing::warn!(what = %o.note, "Endpoint policy applied, with a step missing");
                        }
                        send(report("applied", &d.version, &o.note));
                    }
                }
                // every rule gone and everything put back: done
                if rules.is_empty() && empty {
                    let _ = std::fs::remove_file(&state_path);
                    return;
                }
            }
        }
        if stopping {
            sys.refresh_processes();
            for (pid, p) in sys.processes() {
                let Some(path) = p.exe() else { continue };
                let rule = to_stop(&d, &path.to_string_lossy(), || {
                    let m = std::fs::metadata(path).ok()?;
                    let (len, at) = (m.len(), m.modified().ok());
                    match hashes.get(path) {
                        Some((l, t, h)) if *l == len && *t == at => h.clone(),
                        _ => {
                            let h = std::fs::read(path).ok().map(|b| hex(&Sha256::digest(&b)));
                            hashes.insert(path.to_path_buf(), (len, at, h.clone()));
                            h
                        }
                    }
                });
                if let Some(rule) = rule {
                    let ok = p.kill();
                    tracing::info!(pid = %pid, program = %path.display(), rule, stopped = ok, "Program stopped by endpoint policy");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        tick = tick.wrapping_add(1);
    }
    if let Some(w) = watcher {
        let _ = w.await;
    }
}

/// The site attempts, from Windows' log of finished name lookups: written by Windows in every
/// program that looks a name up, so no browser has to be known.
#[cfg(windows)]
mod lookups {
    use super::*;
    use crate::wevt::win::{last_error, render, wide, Evt, Signal};
    use std::ptr::null;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, WAIT_OBJECT_0};
    use windows_sys::Win32::System::EventLog::{EvtNext, EvtRenderEventXml, EvtSubscribe, EvtSubscribeToFutureEvents, EVT_HANDLE};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, OpenProcess, QueryFullProcessImageNameW, ResetEvent, WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// The same person on the same site in the same program is reported again after this long (as
    /// the manager alerts).
    const AGAIN: Duration = Duration::from_secs(3600);
    const DAY: Duration = Duration::from_secs(86_400);
    type Current = std::sync::RwLock<std::sync::Arc<Desired>>;
    type Seen = HashMap<(String, String, String), Instant>;

    /// Until the collection loops stop; the log may be off at first (`apply` turns it on).
    pub fn watch(d: &Current, buffer: &crate::buffer::EventBuffer, agent: &Value) {
        let mut seen = Seen::new();
        let mut warned = false;
        while crate::collecting() {
            if let Err(e) = read(d, buffer, agent, &mut seen) {
                if !warned {
                    tracing::warn!(error = e, "Windows name lookup log not readable; trying again");
                    warned = true;
                }
            }
            for _ in 0..10 {
                if crate::collecting() {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    fn read(current: &Current, buffer: &crate::buffer::EventBuffer, agent: &Value, seen: &mut Seen) -> Result<(), u32> {
        let signal = Signal(unsafe { CreateEventW(null(), 1, 1, null()) });
        if signal.0.is_null() {
            return Err(last_error());
        }
        let sub = Evt(unsafe {
            EvtSubscribe(0, signal.0, wide(DNS_LOG).as_ptr(), wide("*[System[(EventID=3008)]]").as_ptr(), 0, null(), None, EvtSubscribeToFutureEvents)
        });
        if sub.0 == 0 {
            return Err(last_error());
        }
        let mut batch = [0 as EVT_HANDLE; 64];
        while crate::collecting() {
            if unsafe { WaitForSingleObject(signal.0, 1000) } != WAIT_OBJECT_0 {
                continue;
            }
            unsafe { ResetEvent(signal.0) };
            while crate::collecting() {
                let mut n = 0u32;
                if unsafe { EvtNext(sub.0, batch.len() as u32, batch.as_mut_ptr(), 0, 0, &mut n) } == 0 {
                    match last_error() {
                        ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT if n > 0 => {}
                        ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT => break,
                        e => return Err(e),
                    }
                }
                let d = current.read().unwrap_or_else(|e| e.into_inner()).clone();
                let events: Vec<Evt> = batch[..n as usize].iter().map(|&h| Evt(h)).collect();
                for xml in events.iter().filter_map(|e| render(e.0, EvtRenderEventXml)) {
                    let Some((name, sid, pid)) = lookup(&xml) else { continue };
                    let hit = bad_site_hit(&d, &name).map(|h| ("bad_site_attempt", h)).or_else(|| site_hit(&d, &name).map(|h| ("site_attempt", h.clone())));
                    let (kind, (target, rule, mode)) = match hit {
                        Some(h) => h,
                        None if d.new_sites => match site_key(&name) {
                            Some(site) => ("site_seen", (site, String::new(), String::new())),
                            None => continue,
                        },
                        None => continue,
                    };
                    let process = image(pid).unwrap_or_default();
                    // a site only seen: once a day for the computer
                    let (key, again) = if kind == "site_seen" {
                        ((String::new(), target.clone(), String::new()), DAY)
                    } else {
                        ((sid.clone(), format!("{rule} {target}"), process.to_lowercase()), AGAIN)
                    };
                    if seen.get(&key).is_some_and(|t| t.elapsed() < again) {
                        continue;
                    }
                    if seen.len() > 20_000 {
                        seen.retain(|_, t| t.elapsed() < AGAIN);
                    }
                    seen.insert(key, Instant::now());
                    let user = crate::syscollector::win::account(&sid).unwrap_or(sid);
                    let what = json!({ "kind": kind, "rule_id": rule, "mode": mode, "target": target, "name": name, "user": user, "process": process });
                    buffer.push(json!({
                        "event_type": "ar_log",
                        "timestamp": chrono::Utc::now().to_rfc3339(),
                        "agent": agent,
                        "location": "provigil-policy",
                        "log": format!("provigil_policy: {what}"),
                    }));
                }
            }
        }
        Ok(())
    }

    /// The program of a process ("" when it has ended).
    pub fn image(pid: u32) -> Option<String> {
        let h = Signal(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if h.0.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// (name looked up, the person's SID, process id) of a lookup event's XML. None: a Windows
/// service's lookup (no person behind it), or not such an event.
#[cfg_attr(not(windows), allow(dead_code))]
fn lookup(xml: &str) -> Option<(String, String, u32)> {
    let attr = |k: &str| {
        let i = xml.find(&format!("{k}="))? + k.len() + 1;
        let q = xml[i..].chars().next()?;
        xml[i + 1..].split(q).next().map(str::to_string)
    };
    let sid = attr("UserID")?;
    if ["S-1-5-18", "S-1-5-19", "S-1-5-20"].contains(&sid.as_str()) {
        return None;
    }
    Some((crate::whodata::data(xml, "QueryName")?.to_string(), sid, attr("ProcessID")?.parse().ok()?))
}

/// Puts back everything the rules changed on this PC (the agent is being removed).
#[cfg(windows)]
pub fn remove_all() -> Result<(), String> {
    let p = Path::new(STATE_FILE);
    if !p.exists() {
        return Ok(());
    }
    let mut st = State::load(p);
    let o = apply(&mut Windows::new(), &Desired::default(), &mut st);
    st.save(p)?;
    if st.empty() { Ok(()) } else { Err(o.error.unwrap_or(o.note)) }
}

#[cfg(not(windows))]
pub fn remove_all() -> Result<(), String> {
    Ok(())
}

/// Only the Windows agent enforces (the Linux agent is siem-agent-linux).
#[cfg(not(windows))]
pub async fn run(_: Vec<Value>, _: Vec<String>, _: std::sync::Arc<crate::buffer::EventBuffer>, _: String, _: String) {}

/// The real PC (Windows).
#[cfg(windows)]
pub struct Windows {
    pub hosts_path: PathBuf,
}

#[cfg(windows)]
impl Windows {
    pub fn new() -> Windows {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Windows { hosts_path: PathBuf::from(root).join(r"System32\drivers\etc\hosts") }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// The key under HKLM (the rules only ever use HKLM).
    fn sub(key: &str) -> &str {
        key.split_once('\\').map_or(key, |(_, s)| s)
    }

    fn write(key: &str, name: &str, data: &Data) -> Result<(), String> {
        use windows_sys::Win32::System::Registry::{RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ};
        let (k, n) = (Self::wide(Self::sub(key)), Self::wide(name));
        let rc = match data {
            Data::Sz(s) => {
                let w = Self::wide(s);
                unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), n.as_ptr(), REG_SZ, w.as_ptr().cast(), (w.len() * 2) as u32) }
            }
            Data::Dword(x) => unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), n.as_ptr(), REG_DWORD, (x as *const u32).cast(), 4) },
        };
        if rc == 0 { Ok(()) } else { Err(format!("registry error {rc}")) }
    }

    /// Runs one of Windows' own tools; its output when it succeeded.
    fn tool(name: &str, args: &[&str]) -> Result<String, String> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let o = std::process::Command::new(PathBuf::from(root).join("System32").join(name)).args(args).output().map_err(|e| format!("{name}: {e}"))?;
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        if o.status.success() { Ok(text) } else { Err(format!("{name}: {}", text.split_whitespace().collect::<Vec<_>>().join(" "))) }
    }
}

#[cfg(windows)]
impl Pc for Windows {
    fn private_dns(&self) -> String {
        // "encrypted DNS only", set by the organisation: Windows needs its server, whichever it is
        if self.get(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DoHPolicy").as_deref() == Some("3") {
            return String::new();
        }
        // not readable (a Windows without these settings): nothing in use
        private_dns_to_close(&Self::tool("reg.exe", &["query", r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters", "/s"]).unwrap_or_default())
    }
    fn private_dns_closed(&self) -> bool {
        Self::tool("netsh.exe", &["advfirewall", "firewall", "show", "rule", &format!("name={FIREWALL_RULE}")]).is_ok()
    }
    fn close_private_dns(&mut self, addresses: &str) -> Result<(), String> {
        let name = format!("name={FIREWALL_RULE}");
        // fails when there is none: not an error
        let _ = Self::tool("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &name]);
        if addresses.is_empty() {
            return if self.private_dns_closed() { Err("the rule could not be removed".into()) } else { Ok(()) };
        }
        let ip = format!("remoteip={addresses}");
        for protocol in ["protocol=TCP", "protocol=UDP"] {
            if let Err(e) = Self::tool("netsh.exe", &["advfirewall", "firewall", "add", "rule", &name, "dir=out", "action=block", protocol, "remoteport=443,853", &ip]) {
                // no half rule left that the agent does not know of
                let _ = Self::tool("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &name]);
                return Err(e);
            }
        }
        Ok(())
    }
    fn dns_log(&self) -> bool {
        self.get(&format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{DNS_LOG}"), "Enabled").as_deref() == Some("1")
    }
    fn set_dns_log(&mut self, on: bool) -> Result<(), String> {
        Self::tool("wevtutil.exe", &["sl", DNS_LOG, if on { "/e:true" } else { "/e:false" }, "/q:true"]).map(|_| ())
    }
    fn get(&self, key: &str, name: &str) -> Option<String> {
        crate::rootcheck::reg::value(key, name)
    }
    fn set(&mut self, v: &RegValue) -> Result<(), String> {
        Self::write(&v.key, &v.name, &v.data)
    }
    fn restore(&mut self, key: &str, name: &str, before: Option<&str>, dword: bool) -> Result<(), String> {
        match before {
            Some(b) if dword => Self::write(key, name, &Data::Dword(b.parse().unwrap_or(0))),
            Some(b) => Self::write(key, name, &Data::Sz(b.to_string())),
            None => {
                use windows_sys::Win32::System::Registry::{RegDeleteKeyValueW, HKEY_LOCAL_MACHINE};
                let rc = unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, Self::wide(Self::sub(key)).as_ptr(), Self::wide(name).as_ptr()) };
                // already gone is fine
                if rc == 0 || rc == 2 { Ok(()) } else { Err(format!("registry error {rc}")) }
            }
        }
    }
    fn hosts(&self) -> Result<String, String> {
        match std::fs::read(&self.hosts_path) {
            Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(e.to_string()),
        }
    }
    fn policies_changed(&mut self) {
        // like gpupdate: Chrome and Edge reload their policies on this announcement, at once
        use windows_sys::Win32::System::GroupPolicy::{RefreshPolicyEx, RP_FORCE};
        if unsafe { RefreshPolicyEx(1, RP_FORCE) } == 0 {
            tracing::warn!("Policy refresh not announced; browsers pick the change up at their own next check");
        }
    }
    fn write_hosts(&mut self, text: &str) -> Result<(), String> {
        // a read-only hosts file (some tools set it) is made writable for this write only
        if let Ok(m) = std::fs::metadata(&self.hosts_path) {
            let mut p = m.permissions();
            if p.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                p.set_readonly(false);
                let _ = std::fs::set_permissions(&self.hosts_path, p);
            }
        }
        let tmp = self.hosts_path.with_extension("provigil-tmp");
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.hosts_path).map_err(|e| e.to_string())?;
        // names cached before the change would still resolve
        let _ = std::process::Command::new("ipconfig").arg("/flushdns").output();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        reg: HashMap<(String, String), String>,
        hosts: String,
        fail_hosts: bool,
        announced: u32,
        closed: String,
        dns_log: bool,
    }

    impl Pc for Fake {
        fn get(&self, key: &str, name: &str) -> Option<String> {
            self.reg.get(&(key.into(), name.into())).cloned()
        }
        fn set(&mut self, v: &RegValue) -> Result<(), String> {
            self.reg.insert((v.key.clone(), v.name.clone()), v.data.text());
            Ok(())
        }
        fn restore(&mut self, key: &str, name: &str, before: Option<&str>, _: bool) -> Result<(), String> {
            match before {
                Some(b) => self.reg.insert((key.into(), name.into()), b.into()),
                None => self.reg.remove(&(key.into(), name.into())),
            };
            Ok(())
        }
        fn hosts(&self) -> Result<String, String> {
            Ok(self.hosts.clone())
        }
        fn write_hosts(&mut self, text: &str) -> Result<(), String> {
            if self.fail_hosts {
                return Err("access denied".into());
            }
            self.hosts = text.into();
            Ok(())
        }
        fn policies_changed(&mut self) {
            self.announced += 1;
        }
        fn private_dns(&self) -> String {
            private_dns_to_close("")
        }
        fn private_dns_closed(&self) -> bool {
            !self.closed.is_empty()
        }
        fn close_private_dns(&mut self, addresses: &str) -> Result<(), String> {
            self.closed = addresses.into();
            Ok(())
        }
        fn dns_log(&self) -> bool {
            self.dns_log
        }
        fn set_dns_log(&mut self, on: bool) -> Result<(), String> {
            self.dns_log = on;
            Ok(())
        }
    }

    fn rules() -> Vec<Value> {
        vec![
            json!({ "id": "s1", "kind": "site", "mode": "enforce", "targets": ["chatgpt.com", "manager.acme.com"], "strict": true }),
            json!({ "id": "s2", "kind": "site", "mode": "monitor", "targets": ["poe.com"] }),
            json!({ "id": "a1", "kind": "app", "mode": "enforce", "targets": ["chatgpt.exe", "explorer.exe", format!("sha256:{}", "c".repeat(64))], "message": "No AI apps" }),
            json!({ "id": "q1", "kind": "safe_search", "mode": "enforce", "targets": [] }),
        ]
    }

    #[test]
    fn rules_become_settings() {
        let never = manager_hosts(&["https://manager.acme.com:8443/".into()]);
        assert_eq!(never, vec!["manager.acme.com"]);
        let d = desired(&rules(), "\"C:\\P\\provigil-agent.exe\" --blocked", &never, &HashSet::new());
        let blocked: Vec<_> = d.hosts.iter().filter(|h| !PRIVATE_DNS_NAMES.contains(&h.as_str())).collect();
        assert_eq!(blocked, vec!["chatgpt.com", "www.chatgpt.com"], "monitor rules and the manager are not blocked");
        assert_eq!(d.sites.iter().map(|s| (s.0.as_str(), s.2.as_str())).collect::<Vec<_>>(), vec![("chatgpt.com", "enforce"), ("poe.com", "monitor")]);
        assert_eq!(d.kill_names.keys().collect::<Vec<_>>(), vec!["chatgpt.exe"], "system programs never");
        assert_eq!(d.kill_hashes.len(), 1);
        assert_eq!(d.messages["a1"], "No AI apps");
        let has = |k: &str, n: &str, v: Data| d.values.contains(&rv(k, n, v));
        assert!(has(EDGE, "DnsOverHttpsMode", Data::Sz("off".into())));
        assert!(has(&format!(r"{CHROME}\URLBlocklist"), "9001", Data::Sz("chatgpt.com".into())));
        assert!(has(&format!(r"{FIREFOX}\WebsiteFilter\Block"), "9001", Data::Sz("*://*.chatgpt.com/*".into())));
        assert!(has(CHROME, "ForceGoogleSafeSearch", Data::Dword(1)));
        assert!(has(&format!(r"{IFEO}\chatgpt.exe"), "Debugger", Data::Sz("\"C:\\P\\provigil-agent.exe\" --blocked a1".into())));
        assert!(desired(&[], "x", &[], &HashSet::new()).values.is_empty());
    }

    #[test]
    fn alert_only_watches_every_browser_and_blocks_no_site() {
        let d = desired(&rules()[1..2], "b", &[], &HashSet::new());
        assert!(d.hosts.iter().all(|h| PRIVATE_DNS_NAMES.contains(&h.as_str())) && !d.hosts.is_empty(), "only private DNS is closed");
        for b in CHROMIUM {
            assert!(d.values.contains(&rv(b, "DnsOverHttpsMode", Data::Sz("off".into()))), "{b}");
        }
        assert_eq!(site_hit(&d, "www.POE.com.").map(|s| s.1.as_str()), Some("s2"));
        assert!(site_hit(&d, "notpoe.com").is_none());
        let both = desired(&[json!({ "id": "m", "kind": "site", "mode": "monitor", "targets": ["a.com"] }), json!({ "id": "e", "kind": "site", "mode": "enforce", "targets": ["a.com"] })], "b", &[], &HashSet::new());
        assert_eq!(site_hit(&both, "a.com").map(|s| s.1.as_str()), Some("e"), "the blocking rule is the one reported");
        assert!(desired(&rules()[2..], "b", &[], &HashSet::new()).hosts.is_empty(), "application rules leave DNS alone");
    }

    #[test]
    fn dns_servers_windows_uses_are_never_closed() {
        let reg = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\X\\{5bf0}\\DohInterfaceSettings\\Doh\\1.1.1.1\r\n    DohFlags    REG_QWORD    0x1\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\X\\{5bf0}\\DohInterfaceSettings\\Doh6\\2606:4700:4700:0:0:0:0:1111\r\n";
        let closed = private_dns_to_close(reg);
        let closed: Vec<&str> = closed.split(',').collect();
        assert!(!closed.contains(&"1.1.1.1") && !closed.contains(&"2606:4700:4700::1111"));
        assert!(closed.contains(&"8.8.8.8"));
        assert_eq!(private_dns_to_close("").split(',').count(), PRIVATE_DNS_ADDRESSES.len());
        assert!(PRIVATE_DNS_ADDRESSES.iter().all(|a| a.parse::<std::net::IpAddr>().is_ok()));
    }

    #[test]
    fn known_bad_sites_seen_and_blocked() {
        let list = parse_bad_sites("evil.example\r\nx.workers.dev\nOK.partner.com\nmgr.acme.com\n0.0.0.0 a.com\nnodot\n\n");
        assert_eq!(list.len(), 4, "only plain names: {list:?}");
        let rule = |mode: &str| vec![json!({ "id": "b1", "kind": "bad_sites", "mode": mode, "targets": ["partner.com"] })];
        let never = ["mgr.acme.com".to_string()];
        let mut pc = Fake::default();
        let mut st = State::default();

        // alert only: seen, not blocked; the rest of the platform, the exception and the manager are not
        let d = desired(&rule("monitor"), "b", &never, &list);
        let hit = |d: &Desired, n: &str| bad_site_hit(d, n).map(|h| format!("{} {} {}", h.0, h.1, h.2));
        assert_eq!(hit(&d, "cdn.EVIL.example.").as_deref(), Some("evil.example b1 monitor"));
        for n in ["workers.dev", "y.workers.dev", "notevil.example", "ok.partner.com", "mgr.acme.com", "example"] {
            assert_eq!(hit(&d, n), None, "{n}");
        }
        assert!(apply(&mut pc, &d, &mut st).error.is_none());
        assert!(pc.dns_log && !pc.closed.is_empty() && !pc.hosts.contains("evil.example"), "watched in every browser, not blocked");

        // block: the site and its www.; another sub-domain still opens, so it is reported as visited
        let d = desired(&rule("enforce"), "b", &never, &list);
        assert!(apply(&mut pc, &d, &mut st).tampered.is_empty());
        assert!(pc.hosts.contains("0.0.0.0 evil.example") && pc.hosts.contains("0.0.0.0 x.workers.dev"));
        assert!(!pc.hosts.contains("partner.com") && !pc.hosts.contains("acme.com") && !pc.hosts.contains(" workers.dev"));
        assert_eq!(hit(&d, "www.evil.example").as_deref(), Some("evil.example b1 enforce"));
        assert_eq!(hit(&d, "cdn.evil.example").as_deref(), Some("evil.example b1 monitor"));

        // a shorter list, then no rule: names go, and that is not tampering
        let d = desired(&rule("enforce"), "b", &never, &parse_bad_sites("evil.example"));
        assert!(apply(&mut pc, &d, &mut st).tampered.is_empty());
        assert!(!pc.hosts.contains("x.workers.dev"));
        apply(&mut pc, &desired(&[], "b", &never, &list), &mut st);
        assert!(st.empty() && !pc.hosts.contains("evil") && !pc.dns_log);
    }

    #[test]
    fn sites_told_once() {
        for (n, want) in [("a.b.Example.com.", Some("example.com")), ("www.shop.co.uk", Some("shop.co.uk")), ("x.evil.workers.dev", Some("evil.workers.dev")), ("pc.local", None), ("pc1", None), ("10.0.0.1", None)] {
            assert_eq!(site_key(n).as_deref(), want, "{n}");
        }
        let d = desired(&[json!({ "id": "n1", "kind": "new_sites", "mode": "monitor", "targets": [] })], "b", &[], &HashSet::new());
        assert!(d.watches() && d.hosts.iter().all(|h| PRIVATE_DNS_NAMES.contains(&h.as_str())), "watched, nothing blocked");
    }

    #[test]
    fn lookup_event_read() {
        let xml = |sid: &str| format!("<Event><System><Execution ProcessID='4312' ThreadID='9'/><Security UserID='{sid}'/></System><EventData><Data Name='QueryName'>copilot.microsoft.com</Data><Data Name='QueryType'>1</Data></EventData></Event>");
        assert_eq!(lookup(&xml("S-1-5-21-1-2-3-1001")), Some(("copilot.microsoft.com".into(), "S-1-5-21-1-2-3-1001".into(), 4312)));
        assert_eq!(lookup(&xml("S-1-5-20")), None, "a Windows service");
    }

    /// The read-only half on a real PC.
    #[cfg(windows)]
    #[test]
    fn reads_this_windows() {
        let pc = Windows::new();
        assert!(pc.private_dns().contains("9.9.9.11"), "{}", pc.private_dns());
        pc.dns_log();
        let me = lookups::image(std::process::id()).unwrap();
        assert!(me.to_ascii_lowercase().ends_with(".exe"), "{me}");
        assert!(crate::syscollector::win::account("S-1-5-18").unwrap().contains('\\'));
    }

    #[test]
    fn hosts_section_added_replaced_removed() {
        let base = "# Copyright\r\n127.0.0.1 my.local\r\n";
        let a = hosts_with(base, &["a.com".into()]);
        assert!(a.starts_with(base.trim_end()) && a.contains("0.0.0.0 a.com") && a.contains(":: a.com"));
        let b = hosts_with(&a, &["b.com".into()]);
        assert!(!b.contains("a.com") && b.contains("0.0.0.0 b.com") && b.contains("my.local"));
        assert_eq!(b.matches(BEGIN).count(), 1);
        assert_eq!(hosts_with(&b, &[]), base, "the user's own lines are kept as they were");
    }

    #[test]
    fn apply_restores_and_notices_tamper() {
        let mut pc = Fake { hosts: "127.0.0.1 x\r\n".into(), ..Default::default() };
        // the organisation's own value, already there
        pc.reg.insert((EDGE.into(), "DnsOverHttpsMode".into()), "automatic".into());
        let mut st = State::default();
        let d = desired(&rules(), "b --blocked", &[], &HashSet::new());
        let o = apply(&mut pc, &d, &mut st);
        assert!(o.error.is_none() && o.tampered.is_empty(), "{o:?}");
        assert_eq!(pc.get(EDGE, "DnsOverHttpsMode").as_deref(), Some("off"));
        assert!(pc.hosts.contains("0.0.0.0 chatgpt.com"));
        assert_eq!(pc.announced, 1, "browsers told once");
        assert!(pc.dns_log && pc.closed.contains("8.8.8.8"));
        // nothing changed: a second pass reports nothing, and announces nothing
        assert!(apply(&mut pc, &d, &mut st).tampered.is_empty());
        assert_eq!(pc.announced, 1);
        // someone edits the hosts file and a policy value
        pc.hosts = "127.0.0.1 x\r\n".into();
        pc.reg.insert((CHROME.into(), "DnsOverHttpsMode".into()), "secure".into());
        let o = apply(&mut pc, &d, &mut st);
        assert_eq!(o.tampered.len(), 2, "{:?}", o.tampered);
        pc.closed.clear();
        assert_eq!(apply(&mut pc, &d, &mut st).tampered.len(), 1, "the firewall rule removed");
        assert!(!pc.closed.is_empty(), "put back");
        assert!(pc.hosts.contains("chatgpt.com"), "put back");
        // every rule gone: the organisation's value comes back, the agent's are removed
        let o = apply(&mut pc, &desired(&[], "b", &[], &HashSet::new()), &mut st);
        assert!(o.error.is_none());
        assert_eq!(pc.get(EDGE, "DnsOverHttpsMode").as_deref(), Some("automatic"));
        assert_eq!(pc.get(CHROME, "DnsOverHttpsMode"), None);
        assert!(pc.reg.keys().all(|(k, _)| !k.contains("Image File Execution")));
        assert_eq!(pc.hosts, "127.0.0.1 x\r\n");
        assert!(st.empty() && pc.closed.is_empty() && !pc.dns_log);
        // a lookup log the organisation had on stays on
        pc.dns_log = true;
        apply(&mut pc, &d, &mut st);
        apply(&mut pc, &desired(&[], "b", &[], &HashSet::new()), &mut st);
        assert!(pc.dns_log && st.empty());
    }

    #[test]
    fn failed_step_reported_others_applied() {
        let mut pc = Fake { fail_hosts: true, ..Default::default() };
        let mut st = State::default();
        let o = apply(&mut pc, &desired(&rules(), "b", &[], &HashSet::new()), &mut st);
        assert!(o.error.as_deref().unwrap_or("").contains("hosts"));
        assert_eq!(pc.get(EDGE, "DnsOverHttpsMode").as_deref(), Some("off"));
        assert!(report("apply_failed", "v1", "hosts file: access denied").starts_with("provigil_policy: {"));
    }

    #[test]
    fn stops_by_name_or_hash_never_protected() {
        let d = desired(&rules(), "b", &[], &HashSet::new());
        assert_eq!(to_stop(&d, r"C:\Users\x\ChatGPT.exe", || None), Some("a1"));
        assert_eq!(to_stop(&d, r"C:\Temp\renamed.exe", || Some("C".repeat(64))), Some("a1"));
        assert_eq!(to_stop(&d, r"C:\Temp\other.exe", || Some("d".repeat(64))), None);
        assert_eq!(to_stop(&d, r"C:\Windows\explorer.exe", || Some("c".repeat(64))), None);
    }
}
