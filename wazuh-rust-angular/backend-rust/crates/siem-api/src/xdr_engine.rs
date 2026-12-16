//! XDR correlation engine (specs/xdr-correlation-and-noise.md, phases A2–A6). Per client, every
//! 30 seconds, in the client's database:
//!
//! - **Entities and bindings (A2)**, every 10 minutes: each agent is an entity (role and
//!   criticality: workstation 1.0, server 1.5, domain controller 2.0, or what an admin set);
//!   `pv_bindings` maps addresses to machines (the agent's address and its network cards from
//!   inventory, virtual cards left out; the newest binding wins, so a DHCP change is followed)
//!   and users to machines (Windows logons).
//! - **Signals (A3)**: every host alert (level 3+, CVE findings left out) and network detection
//!   becomes one `pv_signals` row with its risk = base × fidelity × rarity × criticality ×
//!   exposure; an active exception makes it 0. The last 15 minutes each pass, the last 24 hours
//!   once an hour (late events).
//! - **Evidence links (A4)**: `pv_links` by SQL joins: connection (same Community ID as a host
//!   network event, 1.0), logon (network credential attack, then a logon from that address, 0.9),
//!   name (the same remote address in a host and a network signal, 0.6).
//! - **Incidents (A4)**: risk over the threshold (decayed sum, top N per rule), an attack chain
//!   (`windowFunnel` over tactics), one decisive signal, or a strong link with a medium+ network
//!   signal. Grouped by the remote party (else the machine) for 24 hours: a second machine joins
//!   the incident as lateral spread. Each opens one case (AI write-up as every case).
//! - **Feedback (A5)**: rule fidelity from case verdicts, hourly; a Benign verdict adds scoped,
//!   expiring exceptions; rule health.
//! - **Response (A6)**: notify, isolate with approval, or automatic for chains and connection
//!   links with a critical signal, through the AI guardrails.
//!
//! When the engine is on for a client (the default), the old corroboration skips that client.

use std::collections::{HashMap, HashSet};

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::archive::sql_str;
use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: [&str; 8] = [
    "CREATE TABLE IF NOT EXISTS pv_bindings (kind LowCardinality(String), key String, host_id String, source LowCardinality(String), last_seen UInt32) ENGINE = ReplacingMergeTree(last_seen) ORDER BY (kind, key, host_id) TTL toDateTime(last_seen) + INTERVAL 90 DAY",
    "CREATE TABLE IF NOT EXISTS pv_entities (entity String, kind LowCardinality(String), name String, role LowCardinality(String), criticality Float32, manual UInt8, first_seen UInt32, updated_by String, updated_at UInt32) ENGINE = ReplacingMergeTree(updated_at) ORDER BY entity",
    "CREATE TABLE IF NOT EXISTS pv_signals (signal_id String, ts UInt64, entity String, entity_name String, source LowCardinality(String), rule_key String, rule_name String, level UInt8, tactic LowCardinality(String), technique String, base Float32, fidelity Float32, rarity Float32, criticality Float32, exposure Float32, risk Float32, decisive UInt8, community_id String, process String, remote String, user String, exception_id String, ref_id String, inserted DateTime DEFAULT now()) ENGINE = ReplacingMergeTree(inserted) PARTITION BY toDate(toDateTime(intDiv(ts, 1000))) ORDER BY (entity, signal_id) TTL toDateTime(intDiv(ts, 1000)) + INTERVAL 90 DAY",
    "CREATE TABLE IF NOT EXISTS pv_links (link_id String, ts UInt64, kind LowCardinality(String), strength Float32, entity String, a String, b String, proof String) ENGINE = ReplacingMergeTree ORDER BY link_id TTL toDateTime(intDiv(ts, 1000)) + INTERVAL 90 DAY",
    "CREATE TABLE IF NOT EXISTS pv_incident_members (incident_id String, group_key String, entity String, trigger LowCardinality(String), signal_ids Array(String), added UInt32) ENGINE = ReplacingMergeTree(added) ORDER BY (incident_id, entity) TTL toDateTime(added) + INTERVAL 90 DAY",
    "CREATE TABLE IF NOT EXISTS pv_fidelity (rule_key String, tp UInt32, fp UInt32, btp UInt32, updated UInt32) ENGINE = ReplacingMergeTree(updated) ORDER BY rule_key",
    "CREATE TABLE IF NOT EXISTS pv_exceptions (id String, rule_key String, rule_name String, entity String, process String, expires UInt32, reason String, by String, created UInt32, deleted UInt8, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS pv_xdr_settings (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
];

/// Tamper protection (tamper.rs) and YARA matches (yara_edr.rs): decisive on their own.
const DECISIVE_RULES: [u32; 5] = [940102, 940110, 940111, 940112, 940113];
/// Techniques that use a vulnerability: an open High/Critical CVE on the target weighs more.
const EXPLOITS: [&str; 6] = ["T1190", "T1203", "T1210", "T1068", "T1211", "T1212"];
/// Network cards that are not the machine on the wire.
const VIRTUAL: [&str; 10] = ["vethernet", "wsl", "docker", "hyper-v", "virtualbox", "vmware", "tap", "loopback", "br-", "veth"];
const DAY_MS: u64 = 86_400_000;

// ───────────────────────────── settings ─────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Chain {
    pub name: String,
    /// ATT&CK tactics in order, lower case with hyphens (`initial-access`)
    pub tactics: Vec<String>,
    pub window_minutes: u32,
    pub enabled: bool,
}

impl Default for Chain {
    fn default() -> Self {
        Chain { name: String::new(), tactics: Vec::new(), window_minutes: 120, enabled: true }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    pub threshold: f64,
    pub half_life_hours: f64,
    /// signals counted per (rule, machine) in the risk sum
    pub per_rule_cap: u32,
    /// notify | approve | auto
    pub response_mode: String,
    pub chains: Vec<Chain>,
}

impl Default for Settings {
    fn default() -> Self {
        let c = |name: &str, t: &[&str], w: u32| Chain { name: name.into(), tactics: t.iter().map(|s| s.to_string()).collect(), window_minutes: w, enabled: true };
        Settings {
            enabled: true,
            threshold: 100.0,
            half_life_hours: 4.0,
            per_rule_cap: 3,
            response_mode: "notify".into(),
            chains: vec![
                c("Initial access, execution, command and control", &["initial-access", "execution", "command-and-control"], 120),
                c("Credential access, then lateral movement", &["credential-access", "lateral-movement"], 240),
                c("Execution, persistence, command and control", &["execution", "persistence", "command-and-control"], 240),
                c("Defense evasion, then impact", &["defense-evasion", "impact"], 240),
            ],
        }
    }
}

impl Settings {
    fn check(&self) -> Result<(), String> {
        if !(10.0..=100_000.0).contains(&self.threshold) {
            return Err("The risk threshold must be between 10 and 100000".into());
        }
        if !(0.25..=168.0).contains(&self.half_life_hours) {
            return Err("The half-life must be between 15 minutes and 7 days".into());
        }
        if !(1..=20).contains(&self.per_rule_cap) {
            return Err("Signals per rule must be between 1 and 20".into());
        }
        if !["notify", "approve", "auto"].contains(&self.response_mode.as_str()) {
            return Err("Response is notify, approve or auto".into());
        }
        if self.chains.len() > 30 {
            return Err("At most 30 chains".into());
        }
        for c in &self.chains {
            if c.name.trim().is_empty() || !(2..=6).contains(&c.tactics.len()) || !(1..=10_080).contains(&c.window_minutes) {
                return Err(format!("Chain \"{}\": a name, 2 to 6 tactics and a window of 1 minute to 7 days", c.name));
            }
            if c.tactics.iter().any(|t| t.is_empty() || !t.chars().all(|ch| ch.is_ascii_lowercase() || ch == '-')) {
                return Err(format!("Chain \"{}\": tactics are lower case with hyphens, e.g. initial-access", c.name));
            }
        }
        Ok(())
    }
}

pub async fn settings(state: &AppState, tenant: &str) -> Settings {
    let doc: Option<String> = state.db.tenant_client(tenant).query("SELECT doc FROM pv_xdr_settings FINAL WHERE id = 'settings'").fetch_optional().await.ok().flatten();
    doc.and_then(|d| serde_json::from_str(&d).ok()).unwrap_or_default()
}

/// The old corroboration (corroboration.rs) runs only for clients with the engine off.
pub async fn enabled(state: &AppState, tenant: &str) -> bool {
    settings(state, tenant).await.enabled
}

// ───────────────────────────── worker ─────────────────────────────

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(tokio::time::Duration::from_secs(20)).await;
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
        let mut n: u64 = 0;
        loop {
            interval.tick().await;
            if state.db.is_connected() {
                let tenants = crate::predictions::tenant_ids(&state);
                futures_util::StreamExt::for_each_concurrent(futures_util::stream::iter(tenants), crate::TENANTS_AT_ONCE, |t| tick(&state, t, n)).await;
            }
            n += 1;
        }
    });
}

async fn tick(state: &AppState, tenant: String, n: u64) {
    let s = settings(state, &tenant).await;
    if !s.enabled {
        return;
    }
    if n % 20 == 0 {
        refresh_entities(state, &tenant).await;
    }
    let c = state.db.tenant_client(&tenant);
    if n % 120 == 0 {
        refresh_fidelity(&c).await;
    }
    // once an hour the last day again: events of an agent that was offline arrive late
    let minutes = if n % 120 == 1 { 24 * 60 } else { 15 };
    write_signals(&c, minutes).await;
    find_links(&c).await;
    incidents(state, &tenant, &s).await;
}

fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

fn now_s() -> u32 {
    chrono::Utc::now().timestamp().max(0) as u32
}

fn hex16(s: &str) -> String {
    Sha256::digest(s.as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect()
}

// ───────────────────────────── A2: entities and bindings ─────────────────────────────

#[derive(clickhouse::Row, Serialize, Deserialize, Clone, Debug)]
struct Entity {
    entity: String,
    kind: String,
    name: String,
    role: String,
    criticality: f32,
    manual: u8,
    first_seen: u32,
    updated_by: String,
    updated_at: u32,
}

#[derive(clickhouse::Row, Serialize, Deserialize)]
struct Binding {
    kind: String,
    key: String,
    host_id: String,
    source: String,
    last_seen: u32,
}

#[derive(clickhouse::Row, Deserialize)]
struct AgentRow {
    id: String,
    name: String,
    ip: String,
    os: String,
}

/// A role's default criticality.
pub fn role_criticality(role: &str) -> f32 {
    match role {
        "domain_controller" => 2.0,
        "server" => 1.5,
        _ => 1.0,
    }
}

pub fn is_virtual_card(iface: &str) -> bool {
    let i = iface.to_lowercase();
    VIRTUAL.iter().any(|v| i.contains(v))
}

fn usable_ip(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => !v.is_loopback() && !v.is_link_local() && !v.is_unspecified(),
        Ok(std::net::IpAddr::V6(v)) => !v.is_loopback() && !v.is_unspecified() && (v.segments()[0] & 0xffc0) != 0xfe80,
        Err(_) => false,
    }
}

async fn insert_rows<T: clickhouse::Row + Serialize>(c: &clickhouse::Client, table: &str, rows: &[T]) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut ins = c.insert(table).map_err(|e| e.to_string())?;
    for r in rows {
        ins.write(r).await.map_err(|e| e.to_string())?;
    }
    ins.end().await.map_err(|e| e.to_string())
}

async fn refresh_entities(state: &AppState, tenant: &str) {
    let c = state.db.tenant_client(tenant);
    let agents: Vec<AgentRow> = match c.query("SELECT id, name, ip, os FROM siem_agents FINAL WHERE id != '000' LIMIT 100000").fetch_all().await {
        Ok(a) => a,
        Err(_) => return,
    };
    let known: HashMap<String, Entity> = c.query("SELECT ?fields FROM pv_entities FINAL").fetch_all::<Entity>().await.unwrap_or_default().into_iter().map(|e| (e.entity.clone(), e)).collect();
    // a machine that answers Kerberos tickets is a domain controller
    let since = now_ms().saturating_sub(15 * 60_000);
    let dcs: HashSet<String> = c
        .query("SELECT DISTINCT agent_id FROM siem_events WHERE timestamp >= ? AND JSONExtractString(message, 'win', 'system', 'eventID') IN ('4768', '4769')")
        .bind(since)
        .fetch_all::<String>()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let now = now_s();
    let mut entities = Vec::new();
    let mut bindings = Vec::new();
    for a in &agents {
        let old = known.get(&a.id);
        let role = if dcs.contains(&a.id) || old.is_some_and(|o| o.role == "domain_controller") {
            "domain_controller"
        } else if a.os.to_lowercase().contains("server") {
            "server"
        } else {
            "workstation"
        };
        let e = match old {
            // an admin's setting stays
            Some(o) if o.manual == 1 => Entity { name: a.name.clone(), ..o.clone() },
            Some(o) => Entity { name: a.name.clone(), role: role.into(), criticality: role_criticality(role), ..o.clone() },
            None => Entity { entity: a.id.clone(), kind: "host".into(), name: a.name.clone(), role: role.into(), criticality: role_criticality(role), manual: 0, first_seen: now, updated_by: "ProVigil".into(), updated_at: now },
        };
        if old.is_none_or(|o| o.name != e.name || o.role != e.role || o.criticality != e.criticality) {
            entities.push(Entity { updated_at: now, ..e });
        }
        if usable_ip(&a.ip) {
            bindings.push(Binding { kind: "ip".into(), key: a.ip.clone(), host_id: a.id.clone(), source: "agent".into(), last_seen: now });
        }
        if crate::provigil_manager::is_provigil_agent(&a.id).await {
            for r in crate::inventory_store::paged(&a.id, "SELECT iface, address FROM sys_netaddr WHERE address IS NOT NULL", 64).await {
                let (iface, addr) = (r["iface"].as_str().unwrap_or(""), r["address"].as_str().unwrap_or(""));
                if !is_virtual_card(iface) && usable_ip(addr) && addr != a.ip {
                    bindings.push(Binding { kind: "ip".into(), key: addr.into(), host_id: a.id.clone(), source: "inventory".into(), last_seen: now });
                }
            }
        }
    }
    if let Err(e) = insert_rows(&c, "pv_entities", &entities).await {
        warn!("XDR entities of {tenant}: {e}");
    }
    if let Err(e) = insert_rows(&c, "pv_bindings", &bindings).await {
        warn!("XDR bindings of {tenant}: {e}");
    }
    // users to machines from Windows logons (service and machine accounts left out)
    let sql = "INSERT INTO pv_bindings (kind, key, host_id, source, last_seen) \
        SELECT 'user', u, agent_id, 'logon', toUInt32(now()) FROM (SELECT DISTINCT agent_id, lower(JSONExtractString(message, 'win', 'eventdata', 'targetUserName')) AS u \
        FROM siem_events WHERE timestamp >= ? AND JSONExtractString(message, 'win', 'system', 'eventID') = '4624') \
        WHERE u NOT IN ('', '-', 'system', 'anonymous logon', 'local service', 'network service') AND NOT endsWith(u, '$') AND NOT startsWith(u, 'dwm-') AND NOT startsWith(u, 'umfd-')";
    if let Err(e) = c.query(sql).bind(since).execute().await {
        warn!("XDR user bindings of {tenant}: {e}");
    }
}

// ───────────────────────────── A3: signals and risk ─────────────────────────────

#[derive(clickhouse::Row, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Signal {
    pub signal_id: String,
    pub ts: u64,
    pub entity: String,
    pub entity_name: String,
    pub source: String,
    pub rule_key: String,
    pub rule_name: String,
    pub level: u8,
    pub tactic: String,
    pub technique: String,
    pub base: f32,
    pub fidelity: f32,
    pub rarity: f32,
    pub criticality: f32,
    pub exposure: f32,
    pub risk: f32,
    pub decisive: u8,
    pub community_id: String,
    pub process: String,
    pub remote: String,
    pub user: String,
    pub exception_id: String,
    pub ref_id: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct SiemRow {
    id: String,
    timestamp: u64,
    agent_id: String,
    agent_name: String,
    location: String,
    rule_id: u32,
    rule_level: u8,
    rule_description: String,
    mitre_tactic: String,
    mitre_id: String,
    src_ip: String,
    dst_ip: String,
    user: String,
    process: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct NdrRow {
    id: String,
    ts: u64,
    community_id: String,
    name: String,
    src_ip: String,
    dst_ip: String,
    sev: String,
    tags: Vec<String>,
    intel: u8,
}

#[derive(clickhouse::Row, Deserialize, Clone)]
struct Exception {
    id: String,
    rule_key: String,
    entity: String,
    process: String,
}

/// What a batch of signals is weighed with, read once per pass.
#[derive(Default)]
pub struct Weights {
    ip_host: HashMap<String, String>,
    host_ips: HashMap<String, HashSet<String>>,
    names: HashMap<String, String>,
    criticality: HashMap<String, f32>,
    first_seen: HashMap<String, u32>,
    exposed: HashSet<String>,
    fidelity: HashMap<String, (u32, u32, u32)>,
    /// (entity, rule, process) → earlier days it was seen on, in the last 30
    days: HashMap<(String, String, String), u64>,
    exceptions: Vec<Exception>,
    now_s: u32,
}

/// "Defense Evasion, Execution" → "defense-evasion".
pub fn norm_tactic(t: &str) -> String {
    t.split(',').next().unwrap_or("").trim().to_lowercase().replace([' ', '_'], "-")
}

/// A network detection's tactic: the sensor's `t:` tag, else from its name or tags.
pub fn ndr_tactic(name: &str, tags: &[String]) -> String {
    if let Some(t) = tags.iter().find_map(|t| t.strip_prefix("t:")) {
        return norm_tactic(t);
    }
    let n = name.to_uppercase();
    let has = |k: &str| tags.iter().any(|t| t.contains(k));
    if n.contains("EXPLOIT") || n.contains("WEB_SERVER") || n.contains("WEB_SPECIFIC") {
        "initial-access".into()
    } else if n.contains("TROJAN") || n.contains("MALWARE") || n.contains("CNC") || n.contains("USER_AGENTS") || has("beacon") || has("c2") {
        "command-and-control".into()
    } else if n.contains("SCAN") || has("scan") {
        "discovery".into()
    } else if has("brute") || has("arp-spoofing") || has("password") {
        "credential-access".into()
    } else if has("lateral") || has("psexec") {
        "lateral-movement".into()
    } else if has("exfil") {
        "exfiltration".into()
    } else {
        String::new()
    }
}

pub fn siem_base(level: u8) -> f32 {
    match level {
        0..=4 => 1.0,
        5..=6 => 3.0,
        7..=9 => 10.0,
        10..=12 => 25.0,
        _ => 50.0,
    }
}

pub fn ndr_base(sev: &str) -> f32 {
    match sev {
        "CRITICAL" => 50.0,
        "HIGH" => 25.0,
        "MEDIUM" => 10.0,
        "LOW" => 3.0,
        _ => 0.0,
    }
}

/// Measured precision with a prior of two true positives, so one verdict does not swing it.
pub fn fidelity(tp: u32, fp: u32, btp: u32) -> f32 {
    ((tp as f32 + 2.0) / ((tp + fp + btp) as f32 + 2.0)).max(0.05)
}

/// First seen (on no earlier day) weighs 2; seen every day weighs little; half in the
/// machine's first 7 days (learning).
pub fn rarity(earlier_days: u64, learning: bool) -> f32 {
    let r = if earlier_days == 0 { 2.0 } else { (2.0 / (1.0 + earlier_days as f32)).max(0.2) };
    if learning {
        r * 0.5
    } else {
        r
    }
}

fn exploit(technique: &str) -> bool {
    EXPLOITS.iter().any(|e| technique.starts_with(e))
}

impl Weights {
    fn host_of(&self, ip: &str) -> Option<&String> {
        self.ip_host.get(ip)
    }

    /// Weighs a signal: fidelity, rarity, criticality, exposure, an exception, decisive.
    pub fn weigh(&self, s: &mut Signal) {
        let (tp, fp, btp) = self.fidelity.get(&s.rule_key).copied().unwrap_or_default();
        s.fidelity = fidelity(tp, fp, btp);
        let learning = self.first_seen.get(&s.entity).is_some_and(|f| self.now_s.saturating_sub(*f) < 7 * 86_400);
        let days = self.days.get(&(s.entity.clone(), s.rule_key.clone(), s.process.clone())).copied().unwrap_or(0);
        s.rarity = rarity(days, learning);
        s.criticality = self.criticality.get(&s.entity).copied().unwrap_or(1.0);
        s.exposure = if self.exposed.contains(&s.entity) && exploit(&s.technique) { 1.5 } else { 1.0 };
        s.risk = s.base * s.fidelity * s.rarity * s.criticality * s.exposure;
        let p = s.process.to_lowercase();
        if let Some(x) = self.exceptions.iter().find(|x| x.rule_key == s.rule_key && (x.entity.is_empty() || x.entity == s.entity) && (x.process.is_empty() || x.process.to_lowercase() == p)) {
            s.exception_id = x.id.clone();
            s.risk = 0.0;
            return;
        }
        let rule_id: u32 = s.rule_key.strip_prefix("siem:").and_then(|r| r.parse().ok()).unwrap_or(0);
        let decisive = match s.source.as_str() {
            "siem" => DECISIVE_RULES.contains(&rule_id) || (s.level >= 15 && days == 0),
            _ => s.base >= 50.0,
        };
        s.decisive = u8::from(decisive && s.fidelity >= 0.5);
    }

    fn siem(&self, r: &SiemRow) -> Signal {
        // the manager's own alerts are of the devices that sent their logs
        let (entity, name) = if r.agent_id == "000" && !r.location.is_empty() { (format!("src:{}", r.location), r.location.clone()) } else { (r.agent_id.clone(), r.agent_name.clone()) };
        let own = self.host_ips.get(&entity);
        let remote = [&r.src_ip, &r.dst_ip].into_iter().find(|ip| usable_ip(ip) && own.is_none_or(|o| !o.contains(*ip))).cloned().unwrap_or_default();
        let user = r.user.trim();
        let mut s = Signal {
            signal_id: hex16(&format!("siem|{}", r.id)),
            ts: r.timestamp,
            entity,
            entity_name: name,
            source: "siem".into(),
            rule_key: format!("siem:{}", r.rule_id),
            rule_name: r.rule_description.chars().take(300).collect(),
            level: r.rule_level,
            tactic: norm_tactic(&r.mitre_tactic),
            technique: r.mitre_id.split(',').next().unwrap_or("").trim().to_string(),
            base: siem_base(r.rule_level),
            process: r.process.replace("\\\\", "\\"),
            remote,
            user: if user == "-" { String::new() } else { user.to_string() },
            ref_id: r.id.clone(),
            ..Default::default()
        };
        self.weigh(&mut s);
        s
    }

    /// The machine is the side bound to an agent (the destination first); unbound, the internal side.
    fn ndr(&self, r: &NdrRow) -> Option<Signal> {
        let base = ndr_base(&r.sev);
        if base == 0.0 {
            return None;
        }
        let (entity, name, remote) = if let Some(h) = self.host_of(&r.dst_ip) {
            (h.clone(), self.names.get(h).cloned().unwrap_or_else(|| r.dst_ip.clone()), r.src_ip.clone())
        } else if let Some(h) = self.host_of(&r.src_ip) {
            (h.clone(), self.names.get(h).cloned().unwrap_or_else(|| r.src_ip.clone()), r.dst_ip.clone())
        } else if crate::corroboration::is_private(&r.dst_ip) || !crate::corroboration::is_private(&r.src_ip) {
            (format!("ip:{}", r.dst_ip), r.dst_ip.clone(), r.src_ip.clone())
        } else {
            (format!("ip:{}", r.src_ip), r.src_ip.clone(), r.dst_ip.clone())
        };
        let tactic = ndr_tactic(&r.name, &r.tags);
        let mut s = Signal {
            signal_id: hex16(&format!("ndr|{}", r.id)),
            ts: r.ts,
            entity,
            entity_name: name,
            source: "ndr".into(),
            rule_key: format!("ndr:{}", r.name),
            rule_name: r.name.chars().take(300).collect(),
            level: match r.sev.as_str() { "CRITICAL" => 4, "HIGH" => 3, "MEDIUM" => 2, _ => 1 },
            technique: if tactic == "initial-access" { "T1190".into() } else { String::new() },
            tactic,
            // an address on a threat-intel list is a worse sign than the rule's severity alone
            base: if r.intel == 1 { (base * 2.0).min(50.0) } else { base },
            community_id: r.community_id.clone(),
            remote,
            ref_id: r.id.clone(),
            ..Default::default()
        };
        self.weigh(&mut s);
        Some(s)
    }
}

const SIEM_NEW: &str = "SELECT id, timestamp, agent_id, agent_name, location, rule_id, rule_level, rule_description, mitre_tactic, mitre_id, src_ip, dst_ip, user, \
    if(notEmpty(JSONExtractString(alert_json, 'data', 'win', 'eventdata', 'image')), JSONExtractString(alert_json, 'data', 'win', 'eventdata', 'image'), JSONExtractString(alert_json, 'data', 'win', 'eventdata', 'newProcessName')) AS process \
    FROM siem_alerts WHERE timestamp >= ? AND rule_level >= 3 AND position(alert_json, '\"vulnerability-detector\"') = 0 \
    AND id NOT IN (SELECT ref_id FROM pv_signals WHERE ts >= ? AND source = 'siem') ORDER BY timestamp LIMIT 20000";

const NDR_NEW: &str = "SELECT id, ts, community_id, name, src_ip, dst_ip, sev, tags, intel FROM (\
    SELECT concat(community_id, '@', toString(toUnixTimestamp(timestamp))) AS id, toUInt64(toUnixTimestamp(timestamp)) * 1000 AS ts, community_id, \
    if(notEmpty(sigma_hits), sigma_hits[1], if(notEmpty(tags), tags[1], 'NDR detection')) AS name, src_ip, dst_ip, upper(toString(severity)) AS sev, tags, toUInt8(threat_intel) AS intel \
    FROM ndr_hits WHERE timestamp >= toDateTime(intDiv(?, 1000)) AND upper(toString(severity)) IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')) \
    WHERE id NOT IN (SELECT ref_id FROM pv_signals WHERE ts >= ? AND source = 'ndr') ORDER BY ts LIMIT 20000";

async fn weights(c: &clickhouse::Client) -> Weights {
    let mut w = Weights { now_s: now_s(), ..Default::default() };
    let binds: Vec<(String, String)> = c
        .query("SELECT key, argMax(host_id, last_seen) FROM pv_bindings FINAL WHERE kind = 'ip' AND last_seen >= toUInt32(now()) - 7 * 86400 GROUP BY key")
        .fetch_all()
        .await
        .unwrap_or_default();
    for (ip, host) in binds {
        w.host_ips.entry(host.clone()).or_default().insert(ip.clone());
        w.ip_host.insert(ip, host);
    }
    let ents: Vec<(String, String, f32, u32)> = c.query("SELECT entity, name, criticality, first_seen FROM pv_entities FINAL").fetch_all().await.unwrap_or_default();
    for (e, name, crit, first) in ents {
        w.names.insert(e.clone(), name);
        w.criticality.insert(e.clone(), crit);
        w.first_seen.insert(e, first);
    }
    w.exposed = c
        .query("SELECT DISTINCT agent_id FROM siem_vulnerability_state FINAL WHERE deleted = 0 AND JSONExtractString(doc, 'vulnerability', 'severity') IN ('High', 'Critical')")
        .fetch_all::<String>()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let fid: Vec<(String, u32, u32, u32)> = c.query("SELECT rule_key, tp, fp, btp FROM pv_fidelity FINAL").fetch_all().await.unwrap_or_default();
    w.fidelity = fid.into_iter().map(|(k, a, b, d)| (k, (a, b, d))).collect();
    w.exceptions = c.query("SELECT id, rule_key, entity, process FROM pv_exceptions FINAL WHERE deleted = 0 AND expires > toUInt32(now())").fetch_all().await.unwrap_or_default();
    w
}

/// Earlier days (of the last 30) each (machine, rule, program) was seen on.
async fn seen_days(c: &clickhouse::Client, entities: &[String]) -> HashMap<(String, String, String), u64> {
    let today = now_ms() / DAY_MS * DAY_MS;
    let rows: Vec<(String, String, String, u64)> = c
        .query("SELECT entity, rule_key, process, uniqExact(toDate(toDateTime(intDiv(ts, 1000)))) FROM pv_signals WHERE ts >= ? AND ts < ? AND has(?, entity) GROUP BY entity, rule_key, process")
        .bind(today - 30 * DAY_MS)
        .bind(today)
        .bind(entities)
        .fetch_all()
        .await
        .unwrap_or_default();
    rows.into_iter().map(|(e, r, p, d)| ((e, r, p), d)).collect()
}

async fn write_signals(c: &clickhouse::Client, minutes: u64) {
    let from = now_ms().saturating_sub(minutes * 60_000);
    let siem: Vec<SiemRow> = match c.query(SIEM_NEW).bind(from).bind(from.saturating_sub(DAY_MS)).fetch_all().await {
        Ok(r) => r,
        Err(e) => {
            warn!("XDR signals: host alerts not read: {e}");
            Vec::new()
        }
    };
    // a client without a sensor has no NDR tables
    let ndr: Vec<NdrRow> = c.query(NDR_NEW).bind(from).bind(from.saturating_sub(DAY_MS)).fetch_all().await.unwrap_or_default();
    if siem.is_empty() && ndr.is_empty() {
        return;
    }
    let mut w = weights(c).await;
    // rarity is looked up for the machines of this batch (weighed once without it to find them)
    let mut rows: Vec<Signal> = siem.iter().map(|r| w.siem(r)).collect();
    rows.extend(ndr.iter().filter_map(|r| w.ndr(r)));
    let entities: Vec<String> = rows.iter().map(|s| s.entity.clone()).collect::<HashSet<_>>().into_iter().collect();
    w.days = seen_days(c, &entities).await;
    for s in &mut rows {
        s.exception_id.clear();
        s.decisive = 0;
        w.weigh(s);
    }
    if let Err(e) = insert_rows(c, "pv_signals", &rows).await {
        warn!("XDR signals not written: {e}");
    }
}

// ───────────────────────────── A4: evidence links ─────────────────────────────

/// Each link kind as one INSERT … SELECT; ids from the keys, a link already stored is not written again.
const LINKS: [&str; 3] = [
    // connection: a host network event with the Community ID of a network signal
    "INSERT INTO pv_links (link_id, ts, kind, strength, entity, a, b, proof) \
     SELECT lid, ts, 'connection', 1.0, agent_id, signal_id, event_id, image FROM (\
       SELECT substring(hex(SHA256(concat('connection|', s.signal_id, '|', e.agent_id))), 1, 16) AS lid, s.ts AS ts, e.agent_id AS agent_id, s.signal_id AS signal_id, any(e.id) AS event_id, any(e.image) AS image \
       FROM (SELECT signal_id, ts, community_id FROM pv_signals FINAL WHERE source = 'ndr' AND ts >= {FROM} AND startsWith(community_id, '1:')) AS s \
       INNER JOIN (SELECT id, agent_id, community_id, replaceAll(JSONExtractString(message, 'win', 'eventdata', 'image'), '\\\\\\\\', '\\\\') AS image FROM siem_events \
                   WHERE timestamp >= {FROM_EV} AND community_id IN (SELECT community_id FROM pv_signals WHERE source = 'ndr' AND ts >= {FROM})) AS e ON e.community_id = s.community_id \
       GROUP BY lid, ts, agent_id, signal_id) WHERE lid NOT IN (SELECT link_id FROM pv_links WHERE ts >= {FROM_EV})",
    // logon: a network credential attack from an address, then a Windows logon from it within an hour
    "INSERT INTO pv_links (link_id, ts, kind, strength, entity, a, b, proof) \
     SELECT lid, ts, 'logon', 0.9, agent_id, signal_id, event_id, proof FROM (\
       SELECT substring(hex(SHA256(concat('logon|', s.signal_id, '|', e.agent_id))), 1, 16) AS lid, max(e.ts) AS ts, e.agent_id AS agent_id, s.signal_id AS signal_id, any(e.id) AS event_id, \
              concat(any(e.user), ' from ', any(e.ip)) AS proof \
       FROM (SELECT signal_id, ts, remote FROM pv_signals FINAL WHERE source = 'ndr' AND tactic = 'credential-access' AND ts >= {FROM_EV} AND remote != '') AS s \
       INNER JOIN (SELECT id, agent_id, timestamp AS ts, JSONExtractString(message, 'win', 'eventdata', 'ipAddress') AS ip, JSONExtractString(message, 'win', 'eventdata', 'targetUserName') AS user \
                   FROM siem_events WHERE timestamp >= {FROM_EV} AND JSONExtractString(message, 'win', 'system', 'eventID') = '4624') AS e ON e.ip = s.remote \
       WHERE e.ts >= s.ts AND e.ts <= s.ts + 3600000 GROUP BY lid, agent_id, signal_id) WHERE lid NOT IN (SELECT link_id FROM pv_links WHERE ts >= {FROM_EV})",
    // name: the same remote address in a host signal and a network signal within 30 minutes
    "INSERT INTO pv_links (link_id, ts, kind, strength, entity, a, b, proof) \
     SELECT lid, ts, 'name', 0.6, entity, a, b, proof FROM (\
       SELECT substring(hex(SHA256(concat('name|', n.signal_id, '|', h.signal_id))), 1, 16) AS lid, greatest(h.ts, n.ts) AS ts, h.entity AS entity, n.signal_id AS a, h.signal_id AS b, h.remote AS proof \
       FROM (SELECT signal_id, ts, entity, remote FROM pv_signals FINAL WHERE source = 'siem' AND ts >= {FROM} AND remote != '' AND risk > 0) AS h \
       INNER JOIN (SELECT signal_id, ts, remote FROM pv_signals FINAL WHERE source = 'ndr' AND ts >= {FROM} AND remote != '' AND risk > 0) AS n ON h.remote = n.remote \
       WHERE abs(toInt64(h.ts) - toInt64(n.ts)) <= 1800000 LIMIT 5000) WHERE lid NOT IN (SELECT link_id FROM pv_links WHERE ts >= {FROM_EV})",
];

async fn find_links(c: &clickhouse::Client) {
    let from = now_ms().saturating_sub(30 * 60_000);
    for sql in LINKS {
        let q = sql.replace("{FROM_EV}", &(from.saturating_sub(3_600_000)).to_string()).replace("{FROM}", &from.to_string());
        if let Err(e) = c.query(&q).execute().await {
            let e = e.to_string();
            if !e.contains("UNKNOWN_TABLE") {
                warn!("XDR links: {e}");
            }
        }
    }
}

// ───────────────────────────── A4: incidents ─────────────────────────────

#[derive(clickhouse::Row, Deserialize, Clone, Debug)]
struct Cand {
    entity: String,
    name: String,
    score: f64,
    ids: Vec<String>,
    critical: u8,
    rule_name: String,
    remote: String,
}

fn risk_sql(s: &Settings) -> String {
    format!(
        "SELECT entity, any(name) AS name, sum(top) AS score, arrayFlatten(groupArray(ids)) AS ids, max(crit) AS critical, '' AS rule_name, '' AS remote FROM (\
           SELECT entity, any(entity_name) AS name, arraySlice(arrayReverseSort(t -> t.1, groupArray((r, signal_id))), 1, {cap}) AS best, \
                  arraySum(arrayMap(t -> t.1, best)) AS top, arrayMap(t -> t.2, best) AS ids, toUInt8(max(base >= 50)) AS crit \
           FROM (SELECT entity, entity_name, rule_key, signal_id, base, risk * pow(0.5, greatest(0, toFloat64(?) - toFloat64(ts)) / {hl}) AS r FROM pv_signals FINAL WHERE ts >= ? AND risk > 0) \
           GROUP BY entity, rule_key) GROUP BY entity HAVING score >= {th} ORDER BY score DESC LIMIT 100",
        cap = s.per_rule_cap,
        hl = s.half_life_hours * 3_600_000.0,
        th = s.threshold
    )
}

/// A chain opens only while its last step is within the chain's window of now: old steps are history, not a live attack.
/// A chain's steps are medium or worse alerts that are not routine on that machine: Windows' own
/// logons, logoffs and registry changes carry these tactics too, and made a chain every day.
const CHAIN_STEP: &str = "base >= 10 AND risk >= 5";

pub fn chain_sql(c: &Chain) -> String {
    let conds: Vec<String> = c.tactics.iter().map(|t| format!("tactic = '{}'", sql_str(t))).collect();
    let list: Vec<String> = c.tactics.iter().map(|t| format!("'{}'", sql_str(t))).collect();
    format!(
        "SELECT entity, name, score, ids, critical, rule_name, remote FROM (SELECT entity, any(entity_name) AS name, toFloat64(sum(risk)) AS score, groupArrayIf(20)(signal_id, tactic IN ({list})) AS ids, toUInt8(max(base >= 50)) AS critical, \
         '{name}' AS rule_name, '' AS remote, windowFunnel({win})(toDateTime(intDiv(ts, 1000)), {conds}) AS steps \
         FROM pv_signals FINAL WHERE ts >= ? AND {CHAIN_STEP} GROUP BY entity HAVING steps = {n} AND max(ts) >= (toUInt64(toUnixTimestamp(now())) - {win}) * 1000 LIMIT 100)",
        list = list.join(", "),
        name = sql_str(&c.name),
        win = u64::from(c.window_minutes) * 60,
        conds = conds.join(", "),
        n = c.tactics.len()
    )
}

const DECISIVE_SQL: &str = "SELECT entity, entity_name AS name, toFloat64(risk) AS score, [signal_id] AS ids, toUInt8(base >= 50) AS critical, rule_name, remote \
    FROM pv_signals FINAL WHERE ts >= ? AND decisive = 1 ORDER BY ts LIMIT 500";

const LINKED_SQL: &str = "SELECT l.entity AS entity, l.entity AS name, toFloat64(s.risk) AS score, [l.a] AS ids, toUInt8(s.base >= 50) AS critical, concat(l.kind, '|', s.rule_name) AS rule_name, s.remote AS remote \
    FROM (SELECT entity, a, kind FROM pv_links FINAL WHERE ts >= ? AND strength >= 0.9) AS l \
    INNER JOIN (SELECT signal_id, rule_name, risk, base, remote FROM pv_signals FINAL WHERE ts >= ? AND source = 'ndr' AND base >= 10 AND risk > 0) AS s ON s.signal_id = l.a LIMIT 500";

/// One incident per attacker (the remote party), else per machine, for 24 hours.
pub fn group_key(entity: &str, remote: &str) -> String {
    if remote.is_empty() {
        format!("entity:{entity}")
    } else {
        format!("remote:{remote}")
    }
}

pub fn incident_id(tenant: &str, group: &str, day: u64) -> String {
    format!("pv-{}", hex16(&format!("{tenant}|{group}|{day}")))
}

#[derive(Clone, Debug)]
pub struct Trigger {
    pub kind: String,
    pub cand_entity: String,
    pub name: String,
    pub score: f64,
    pub ids: Vec<String>,
    pub critical: bool,
    pub what: String,
    pub remote: String,
}

/// Every signal of a trigger is in an earlier incident: nothing new.
fn already_reported(ids: &[String], reported: &HashSet<String>) -> bool {
    !ids.is_empty() && ids.iter().all(|i| reported.contains(i))
}

/// The order in which triggers name an incident (the strongest proof first).
fn rank(kind: &str) -> u8 {
    match kind {
        "connection" => 0,
        "logon" => 1,
        "chain" => 2,
        "decisive" => 3,
        _ => 4,
    }
}

fn confidence(kind: &str) -> u8 {
    match kind {
        "connection" => 100,
        "logon" => 90,
        "chain" => 85,
        "decisive" => 80,
        _ => 70,
    }
}

async fn incidents(state: &AppState, tenant: &str, s: &Settings) {
    let c = state.db.tenant_client(tenant);
    let from = now_ms().saturating_sub(DAY_MS);
    let mut triggers: Vec<Trigger> = Vec::new();
    let mut add = |kind: &str, rows: Vec<Cand>| {
        for r in rows {
            let (kind, what) = match r.rule_name.split_once('|') {
                Some((k, w)) if kind == "link" => (k.to_string(), w.to_string()),
                _ => (kind.to_string(), r.rule_name.clone()),
            };
            triggers.push(Trigger { kind, cand_entity: r.entity, name: r.name, score: r.score, ids: r.ids, critical: r.critical == 1, what, remote: r.remote });
        }
    };
    match c.query(&risk_sql(s)).bind(now_ms()).bind(from).fetch_all::<Cand>().await {
        Ok(r) => add("risk", r),
        Err(e) => warn!("XDR risk of {tenant}: {e}"),
    }
    for ch in s.chains.iter().filter(|c| c.enabled) {
        match c.query(&chain_sql(ch)).bind(from).fetch_all::<Cand>().await {
            Ok(r) => add("chain", r),
            Err(e) => warn!("XDR chain \"{}\" of {tenant}: {e}", ch.name),
        }
    }
    match c.query(DECISIVE_SQL).bind(from).fetch_all::<Cand>().await {
        Ok(r) => add("decisive", r),
        Err(e) => warn!("XDR decisive signals of {tenant}: {e}"),
    }
    if let Ok(r) = c.query(LINKED_SQL).bind(from).bind(from).fetch_all::<Cand>().await {
        add("link", r);
    }
    if triggers.is_empty() {
        return;
    }
    triggers.sort_by_key(|t| rank(&t.kind));
    // the incidents of the last day, by group: a trigger of a known group joins it
    let known: Vec<(String, String, String)> = c
        .query("SELECT incident_id, group_key, entity FROM pv_incident_members FINAL WHERE added >= toUInt32(now()) - 86400")
        .fetch_all()
        .await
        .unwrap_or_default();
    // signals look back a day: those of yesterday's incidents must not open a new one today
    let reported: HashSet<String> = c
        .query("SELECT DISTINCT arrayJoin(signal_ids) FROM pv_incident_members FINAL WHERE added >= toUInt32(now()) - 2 * 86400")
        .fetch_all()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    triggers.retain(|t| !already_reported(&t.ids, &reported));
    let mut by_group: HashMap<String, String> = HashMap::new();
    let mut members: HashSet<(String, String)> = HashSet::new();
    for (id, g, e) in known {
        by_group.entry(g).or_insert(id.clone());
        members.insert((id, e));
    }
    let day = now_ms() / DAY_MS;
    for t in triggers {
        let group = group_key(&t.cand_entity, &t.remote);
        if let Some(id) = by_group.get(&group).cloned() {
            if members.insert((id.clone(), t.cand_entity.clone())) {
                spread(state, tenant, &id, &group, &t).await;
            }
            continue;
        }
        let id = incident_id(tenant, &group, day);
        by_group.insert(group.clone(), id.clone());
        members.insert((id.clone(), t.cand_entity.clone()));
        open(state, tenant, s, &id, &group, &t).await;
    }
}

#[derive(clickhouse::Row, Deserialize, Serialize, Clone, Debug)]
struct Brief {
    signal_id: String,
    ts: u64,
    source: String,
    rule_name: String,
    tactic: String,
    process: String,
    user: String,
    remote: String,
    ref_id: String,
    community_id: String,
    risk: f32,
}

#[derive(clickhouse::Row, Serialize, Deserialize)]
struct Member {
    incident_id: String,
    group_key: String,
    entity: String,
    trigger: String,
    signal_ids: Vec<String>,
    added: u32,
}

async fn briefs(c: &clickhouse::Client, ids: &[String]) -> Vec<Brief> {
    c.query("SELECT signal_id, ts, source, rule_name, tactic, process, user, remote, ref_id, community_id, risk FROM pv_signals FINAL WHERE has(?, signal_id) ORDER BY ts LIMIT 200")
        .bind(ids)
        .fetch_all()
        .await
        .unwrap_or_default()
}

fn time_of(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64).map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string()).unwrap_or_default()
}

fn file_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// Title and opening sentence of an incident.
pub fn headline(t: &Trigger, host: &str, process: &str) -> (String, String) {
    let prog = if process.is_empty() { "a program".to_string() } else { file_name(process).to_string() };
    match t.kind.as_str() {
        "connection" => (format!("XDR: {prog} on {host} made the connection flagged: {}", t.what), format!("The network detection \"{}\" is on a connection that {prog} on {host} opened (same Community ID).", t.what)),
        "logon" => (format!("XDR: network credential attack, then a logon on {host} from {}", t.remote), format!("The network detection \"{}\" from {} was followed by a successful logon on {host} from that address within an hour.", t.what, t.remote)),
        "chain" => (format!("XDR: {} on {host}", t.what), format!("The attack chain \"{}\" happened on {host}, its steps in order within the chain's window.", t.what)),
        "decisive" => (format!("XDR: {} on {host}", t.what), format!("\"{}\" on {host} is decisive on its own.", t.what)),
        _ => (format!("XDR: {host} risk {:.0} from {} signal(s)", t.score, t.ids.len()), format!("{host}'s risk reached {:.0}, over the client's threshold: rare, linked or severe signals added up (each rule counted a few times only, older ones counting less).", t.score)),
    }
}

async fn open(state: &AppState, tenant: &str, s: &Settings, id: &str, group: &str, t: &Trigger) {
    let c = state.db.tenant_client(tenant);
    let sigs = briefs(&c, &t.ids).await;
    let agent: Option<(String, String)> = c.query("SELECT name, ip FROM siem_agents FINAL WHERE id = ? LIMIT 1").bind(&t.cand_entity).fetch_optional().await.ok().flatten();
    let host = agent.as_ref().map(|a| a.0.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| t.name.clone());
    let host_ip = agent.as_ref().map(|a| a.1.clone()).unwrap_or_else(|| t.cand_entity.strip_prefix("ip:").unwrap_or("").to_string());
    let process = sigs.iter().find(|b| !b.process.is_empty()).map(|b| b.process.clone()).unwrap_or_default();
    // the program of a connection link is on the link
    let process = if t.kind == "connection" && process.is_empty() {
        c.query("SELECT proof FROM pv_links FINAL WHERE kind = 'connection' AND has(?, a) AND entity = ? LIMIT 1").bind(&t.ids).bind(&t.cand_entity).fetch_optional::<String>().await.ok().flatten().unwrap_or_default()
    } else {
        process
    };
    let (title, opening) = headline(t, &host, &process);
    // a chain is critical only with a severe step or enough risk; otherwise high, so routine chains do not start a P1 clock
    let critical = t.critical || t.kind == "connection" || (t.kind == "chain" && t.score >= s.threshold);
    let timeline: Vec<String> = sigs
        .iter()
        .map(|b| {
            let mut l = format!("{} [{}] {}", time_of(b.ts), if b.source == "ndr" { "network" } else { "host" }, b.rule_name);
            if !b.tactic.is_empty() {
                l.push_str(&format!(" ({})", b.tactic));
            }
            if !b.process.is_empty() {
                l.push_str(&format!(", {}", file_name(&b.process)));
            }
            if !b.user.is_empty() {
                l.push_str(&format!(", user {}", b.user));
            }
            if !b.remote.is_empty() {
                l.push_str(&format!(", other side {}", b.remote));
            }
            l
        })
        .collect();
    let description = format!("{opening}\n\nTimeline:\n{}", timeline.join("\n"));
    let first = |src: &str| sigs.iter().find(|b| b.source == src);
    let evidence = json!({ "trigger": t.kind, "score": t.score, "group": group, "entity": t.cand_entity, "signals": sigs });
    let inc = crate::db::ClickHouseIncidentRow {
        incident_id: id.to_string(),
        timestamp: now_ms(),
        title: title.clone(),
        severity: if critical { "critical" } else { "high" }.into(),
        host_ip: host_ip.clone(),
        agent_id: if agent.is_some() { t.cand_entity.clone() } else { String::new() },
        agent_name: host.clone(),
        attacker_ip: t.remote.clone(),
        ndr_threat_id: first("ndr").map(|b| b.ref_id.clone()).unwrap_or_default(),
        siem_alert_id: first("siem").map(|b| b.ref_id.clone()).unwrap_or_default(),
        ndr_signature: first("ndr").map(|b| b.rule_name.clone()).unwrap_or_default(),
        siem_rule_description: first("siem").map(|b| b.rule_name.clone()).unwrap_or_else(|| opening.clone()),
        status: "open".into(),
        link: t.kind.clone(),
        confidence: confidence(&t.kind),
        process: process.clone(),
        evidence: evidence.to_string(),
    };
    state.db.insert_incident(tenant, &inc).await;
    let member = Member { incident_id: id.into(), group_key: group.into(), entity: t.cand_entity.clone(), trigger: t.kind.clone(), signal_ids: t.ids.clone(), added: now_s() };
    if let Err(e) = insert_rows(&c, "pv_incident_members", &[member]).await {
        warn!("XDR incident {id} of {tenant}: members not written: {e}");
    }
    let hit_ids: Vec<String> = sigs.iter().map(|b| b.ref_id.clone()).collect();
    let cid = sigs.iter().find(|b| !b.community_id.is_empty()).map(|b| b.community_id.clone()).unwrap_or_default();
    let case = crate::ndr_incidents::NewCase {
        title: title.clone(),
        description,
        severity: if critical { "CRITICAL" } else { "HIGH" },
        src_ip: &t.remote,
        dst_ip: &host_ip,
        community_id: &cid,
        hit_ids: &hit_ids,
        tags: vec![crate::corroboration::XDR_TAG.to_string(), format!("xdr:{id}"), format!("xdr-link:{}", t.kind)],
    };
    let case_id = match crate::ndr_incidents::open_case(state, tenant, case).await {
        Ok((case_id, _)) => case_id,
        Err(e) => {
            warn!("XDR incident {id} of {tenant}: case not opened: {e}");
            return;
        }
    };
    if let Some(note) = respond(state, tenant, s, id, t, critical, agent.is_some().then_some((t.cand_entity.as_str(), host_ip.as_str()))).await {
        comment(state, tenant, &case_id, &note).await;
    }
}

async fn comment(state: &AppState, tenant: &str, case_id: &str, text: &str) {
    let _ = state
        .db
        .tenant_client(tenant)
        .query("INSERT INTO soar_case_comments (id, case_id, author, comment, tenant_id) VALUES (?, ?, 'ProVigil XDR', ?, ?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(case_id)
        .bind(text)
        .bind(tenant)
        .execute()
        .await;
}

/// A second machine in an incident's group: lateral spread, noted on its case.
async fn spread(state: &AppState, tenant: &str, id: &str, group: &str, t: &Trigger) {
    let c = state.db.tenant_client(tenant);
    let member = Member { incident_id: id.into(), group_key: group.into(), entity: t.cand_entity.clone(), trigger: t.kind.clone(), signal_ids: t.ids.clone(), added: now_s() };
    let _ = insert_rows(&c, "pv_incident_members", &[member]).await;
    let case: Option<String> = c.query("SELECT id FROM soar_cases FINAL WHERE has(tags, ?) LIMIT 1").bind(format!("xdr:{id}")).fetch_optional().await.ok().flatten();
    if let Some(case_id) = case {
        let sigs = briefs(&c, &t.ids).await;
        let names: Vec<String> = sigs.iter().take(5).map(|b| b.rule_name.clone()).collect();
        comment(state, tenant, &case_id, &format!("Also on {} ({}): {}. Same attacker or machine within 24 hours: lateral spread or a second step.", t.name, t.kind, names.join("; "))).await;
    }
}

/// A6: the client's response policy. Every action goes through the AI guardrails (decisions.rs).
async fn respond(state: &AppState, tenant: &str, s: &Settings, id: &str, t: &Trigger, critical: bool, agent: Option<(&str, &str)>) -> Option<String> {
    let (agent_id, ip) = agent.filter(|a| !a.1.is_empty())?;
    let playbook = format!("XDR incident {id}");
    match s.response_mode.as_str() {
        "auto" if critical && matches!(t.kind.as_str(), "chain" | "connection") => {
            let pb = provigil_common::soar::SoarNativePlaybook {
                id: id.into(), name: playbook.clone(), description: String::new(), enabled: 1, cond_field: String::new(), cond_op: String::new(), cond_value: String::new(),
                action_type: "isolate_host".into(), action_config: "{}".into(), run_count: 0, last_run: None, created_at: String::new(), updated_at: String::new(), tenant_id: tenant.into(),
            };
            let ctx = provigil_common::soar::SoarContext {
                severity: "CRITICAL".into(),
                tenant_id: tenant.into(),
                src_ip: t.remote.clone(),
                alert: Some(json!({ "id": id, "agent": { "id": agent_id, "ip": ip }, "rule": { "id": "0", "level": 15, "description": playbook } })),
                ..Default::default()
            };
            Some(match crate::decisions::gate_network(state, &pb, &ctx).await {
                Ok(()) => match crate::response::isolate(state, tenant, ip, None, None, "", "xdr", &format!("{playbook}: {}", t.what), Some(agent_id)).await {
                    Ok((_, m)) => format!("Isolated automatically (client policy: automatic for chains and connection links with a critical signal): {m}"),
                    Err(e) => format!("Automatic isolation failed: {e}"),
                },
                Err((_, m)) => format!("Isolation not run automatically: {m}"),
            })
        }
        "approve" | "auto" => Some(match crate::decisions::gate_action(state, tenant, "ProVigil XDR", "isolate_host", ip, true, json!({ "ip": ip, "agent_id": agent_id, "playbook": playbook })).await {
            Ok(()) => "Isolation allowed by the guardrails but not run (approval mode).".into(),
            Err((_, m)) => format!("Isolation of {ip} asked for approval: {m}"),
        }),
        _ => None,
    }
}

// ───────────────────────────── A5: feedback ─────────────────────────────

/// Per rule: cases with each verdict that contain one of its signals (a case counts once).
const FIDELITY_SQL: &str = "INSERT INTO pv_fidelity (rule_key, tp, fp, btp, updated) \
    SELECT s.rule_key, uniqExactIf(v.case_id, v.verdict = 'True Positive'), uniqExactIf(v.case_id, v.verdict = 'False Positive'), uniqExactIf(v.case_id, v.verdict = 'Benign'), toUInt32(now()) \
    FROM (SELECT c.id AS case_id, arrayJoin(c.hit_ids) AS ref, d.verdict AS verdict FROM (SELECT id, hit_ids FROM soar_cases FINAL) AS c \
          INNER JOIN (SELECT case_id, JSONExtractString(doc, 'disposition') AS verdict FROM soar_case_details FINAL) AS d ON d.case_id = c.id \
          WHERE d.verdict IN ('True Positive', 'False Positive', 'Benign')) AS v \
    INNER JOIN (SELECT DISTINCT ref_id, rule_key FROM pv_signals) AS s ON s.ref_id = v.ref GROUP BY s.rule_key";

async fn refresh_fidelity(c: &clickhouse::Client) {
    if let Err(e) = c.query(FIDELITY_SQL).execute().await {
        warn!("XDR fidelity: {e}");
    }
}

/// A case closed as Benign: its rules stop counting for that machine and program for 90 days
/// (one exception per rule, machine and program; listed with their hits on the tuning page).
pub async fn exceptions_from_case(state: &AppState, tenant: &str, case_id: &str, by: &str) -> usize {
    let c = state.db.tenant_client(tenant);
    let rows: Vec<(String, String, String, String)> = c
        .query("SELECT rule_key, any(rule_name), entity, process FROM pv_signals FINAL WHERE has((SELECT hit_ids FROM soar_cases FINAL WHERE id = ? LIMIT 1), ref_id) GROUP BY rule_key, entity, process LIMIT 20")
        .bind(case_id)
        .fetch_all()
        .await
        .unwrap_or_default();
    let now = now_s();
    let ex: Vec<ExceptionRow> = rows
        .into_iter()
        .map(|(rule_key, rule_name, entity, process)| ExceptionRow {
            id: hex16(&format!("{rule_key}|{entity}|{process}")),
            rule_key,
            rule_name,
            entity,
            process,
            expires: now + 90 * 86_400,
            reason: format!("Benign verdict on case {case_id}"),
            by: by.into(),
            created: now,
            deleted: 0,
            version: now_ms(),
        })
        .collect();
    let n = ex.len();
    if let Err(e) = insert_rows(&c, "pv_exceptions", &ex).await {
        warn!("XDR exceptions from case {case_id}: {e}");
        return 0;
    }
    n
}

#[derive(clickhouse::Row, Serialize, Deserialize, Clone, Debug)]
pub struct ExceptionRow {
    pub id: String,
    pub rule_key: String,
    pub rule_name: String,
    pub entity: String,
    pub process: String,
    pub expires: u32,
    pub reason: String,
    pub by: String,
    pub created: u32,
    pub deleted: u8,
    pub version: u64,
}

// ───────────────────────────── API ─────────────────────────────

fn reply(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "error": m.into() }))).into_response()
}

/// `GET /api/xdr/engine/settings`
pub async fn get_settings(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    Json(json!({ "settings": settings(&state, &ctx.scope()).await, "defaults": Settings::default() })).into_response()
}

/// `PUT /api/xdr/engine/settings` (tenant admin)
pub async fn put_settings(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(s): Json<Settings>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return reply(StatusCode::FORBIDDEN, "Only a tenant admin changes the correlation settings");
    }
    if let Err(e) = s.check() {
        return reply(StatusCode::BAD_REQUEST, e);
    }
    let doc = serde_json::to_string(&s).unwrap_or_default();
    match state.db.tenant_client(&tenant).query("INSERT INTO pv_xdr_settings (id, doc, version) VALUES ('settings', ?, ?)").bind(doc).bind(now_ms()).execute().await {
        Ok(()) => Json(json!({ "status": "ok", "settings": s })).into_response(),
        Err(e) => reply(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

/// `GET /api/xdr/entities`: machines with role, criticality and today's risk.
pub async fn list_entities(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let c = state.db.tenant_client(&ctx.scope());
    let ents: Vec<Entity> = c.query("SELECT ?fields FROM pv_entities FINAL ORDER BY name LIMIT 5000").fetch_all().await.unwrap_or_default();
    let risk: HashMap<String, (f64, u64)> = c
        .query("SELECT entity, sum(risk), count() FROM pv_signals FINAL WHERE ts >= ? GROUP BY entity")
        .bind(now_ms().saturating_sub(DAY_MS))
        .fetch_all::<(String, f64, u64)>()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(e, r, n)| (e, (r, n)))
        .collect();
    let now = now_s();
    let rows: Vec<Value> = ents
        .into_iter()
        .map(|e| {
            let (r, n) = risk.get(&e.entity).copied().unwrap_or_default();
            json!({ "entity": e.entity, "name": e.name, "role": e.role, "criticality": e.criticality, "manual": e.manual == 1, "learning": now.saturating_sub(e.first_seen) < 7 * 86_400, "risk_24h": r, "signals_24h": n })
        })
        .collect();
    Json(json!({ "entities": rows })).into_response()
}

#[derive(Deserialize)]
pub struct EntityBody {
    role: Option<String>,
    criticality: Option<f32>,
    /// back to the automatic role and criticality
    reset: Option<bool>,
}

/// `PUT /api/xdr/entities/:id` (tenant admin)
pub async fn put_entity(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>, Json(b): Json<EntityBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return reply(StatusCode::FORBIDDEN, "Only a tenant admin sets criticality");
    }
    let c = state.db.tenant_client(&tenant);
    let Some(mut e) = c.query("SELECT ?fields FROM pv_entities FINAL WHERE entity = ?").bind(&id).fetch_optional::<Entity>().await.ok().flatten() else {
        return reply(StatusCode::NOT_FOUND, "No such machine");
    };
    if b.reset == Some(true) {
        e.manual = 0;
        e.criticality = role_criticality(&e.role);
    } else {
        if let Some(r) = b.role {
            if !["workstation", "server", "domain_controller", "critical"].contains(&r.as_str()) {
                return reply(StatusCode::BAD_REQUEST, "Role is workstation, server, domain_controller or critical");
            }
            e.role = r;
        }
        e.criticality = b.criticality.unwrap_or(e.criticality);
        if !(0.1..=5.0).contains(&e.criticality) {
            return reply(StatusCode::BAD_REQUEST, "Criticality is between 0.1 and 5");
        }
        e.manual = 1;
    }
    e.updated_by = ctx.username.clone();
    e.updated_at = now_s().max(e.updated_at + 1);
    match insert_rows(&c, "pv_entities", &[e.clone()]).await {
        Ok(()) => Json(json!({ "status": "ok", "entity": e })).into_response(),
        Err(m) => reply(StatusCode::SERVICE_UNAVAILABLE, m),
    }
}

/// `GET /api/xdr/exceptions`: active exceptions with how many signals each hid (30 days).
pub async fn list_exceptions(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let c = state.db.tenant_client(&ctx.scope());
    let rows: Vec<ExceptionRow> = c.query("SELECT ?fields FROM pv_exceptions FINAL WHERE deleted = 0 AND expires > toUInt32(now()) ORDER BY created DESC LIMIT 2000").fetch_all().await.unwrap_or_default();
    let hits: HashMap<String, u64> = c
        .query("SELECT exception_id, count() FROM pv_signals FINAL WHERE exception_id != '' AND ts >= ? GROUP BY exception_id")
        .bind(now_ms().saturating_sub(30 * DAY_MS))
        .fetch_all::<(String, u64)>()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let out: Vec<Value> = rows.into_iter().map(|r| { let h = hits.get(&r.id).copied().unwrap_or(0); json!({ "exception": r, "hits_30d": h }) }).collect();
    Json(json!({ "exceptions": out })).into_response()
}

#[derive(Deserialize)]
pub struct ExceptionBody {
    rule_key: String,
    #[serde(default)]
    entity: String,
    #[serde(default)]
    process: String,
    days: Option<u32>,
    reason: String,
}

/// `POST /api/xdr/exceptions` (tenant admin): a rule, optionally for one machine and one program.
pub async fn add_exception(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(b): Json<ExceptionBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return reply(StatusCode::FORBIDDEN, "Only a tenant admin adds exceptions");
    }
    let days = b.days.unwrap_or(90);
    if !(b.rule_key.starts_with("siem:") || b.rule_key.starts_with("ndr:")) || b.rule_key.len() > 400 || b.reason.trim().is_empty() || !(1..=365).contains(&days) || b.entity.len() > 200 || b.process.len() > 1000 {
        return reply(StatusCode::BAD_REQUEST, "A rule (siem:<id> or ndr:<name>), a reason and 1 to 365 days");
    }
    let c = state.db.tenant_client(&tenant);
    let rule_name: String = c.query("SELECT any(rule_name) FROM pv_signals WHERE rule_key = ?").bind(&b.rule_key).fetch_one().await.unwrap_or_default();
    let now = now_s();
    let row = ExceptionRow {
        id: hex16(&format!("{}|{}|{}", b.rule_key, b.entity, b.process)),
        rule_key: b.rule_key,
        rule_name,
        entity: b.entity,
        process: b.process,
        expires: now + days * 86_400,
        reason: b.reason.trim().chars().take(500).collect(),
        by: ctx.username.clone(),
        created: now,
        deleted: 0,
        version: now_ms(),
    };
    match insert_rows(&c, "pv_exceptions", &[row.clone()]).await {
        Ok(()) => Json(json!({ "status": "ok", "exception": row })).into_response(),
        Err(m) => reply(StatusCode::SERVICE_UNAVAILABLE, m),
    }
}

/// `DELETE /api/xdr/exceptions/:id` (tenant admin)
pub async fn delete_exception(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return reply(StatusCode::FORBIDDEN, "Only a tenant admin removes exceptions");
    }
    let c = state.db.tenant_client(&tenant);
    let Some(mut r) = c.query("SELECT ?fields FROM pv_exceptions FINAL WHERE id = ? AND deleted = 0").bind(&id).fetch_optional::<ExceptionRow>().await.ok().flatten() else {
        return reply(StatusCode::NOT_FOUND, "No such exception");
    };
    r.deleted = 1;
    r.version = now_ms().max(r.version + 1);
    match insert_rows(&c, "pv_exceptions", &[r]).await {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(m) => reply(StatusCode::SERVICE_UNAVAILABLE, m),
    }
}

/// Loud (more than 20 signals per machine per day) and wrong (fidelity under 0.3): to tune.
pub fn loud_and_wrong(per_host_day: f64, fidelity: f32) -> bool {
    per_host_day > 20.0 && fidelity < 0.3
}

#[derive(clickhouse::Row, Deserialize)]
struct Health {
    rule_key: String,
    rule_name: String,
    signals: u64,
    hosts: u64,
    in_incidents: u64,
    hidden: u64,
}

/// `GET /api/xdr/rule-health`: the last 7 days per rule.
pub async fn rule_health(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let c = state.db.tenant_client(&ctx.scope());
    let from = now_ms().saturating_sub(7 * DAY_MS);
    let sql = "SELECT rule_key, any(rule_name) AS rule_name, count() AS signals, uniqExact(entity) AS hosts, \
        countIf(has((SELECT groupArray(sid) FROM (SELECT arrayJoin(signal_ids) AS sid FROM pv_incident_members FINAL)), signal_id)) AS in_incidents, countIf(exception_id != '') AS hidden \
        FROM pv_signals FINAL WHERE ts >= ? GROUP BY rule_key ORDER BY signals DESC LIMIT 300";
    let rows: Vec<Health> = match c.query(sql).bind(from).fetch_all().await {
        Ok(r) => r,
        Err(e) => return reply(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    };
    let fid: HashMap<String, (u32, u32, u32)> = c.query("SELECT rule_key, tp, fp, btp FROM pv_fidelity FINAL").fetch_all::<(String, u32, u32, u32)>().await.unwrap_or_default().into_iter().map(|(k, a, b, d)| (k, (a, b, d))).collect();
    let out: Vec<Value> = rows
        .into_iter()
        .map(|h| {
            let (tp, fp, btp) = fid.get(&h.rule_key).copied().unwrap_or_default();
            let f = fidelity(tp, fp, btp);
            let per = h.signals as f64 / h.hosts.max(1) as f64 / 7.0;
            json!({
                "rule_key": h.rule_key, "rule_name": h.rule_name, "signals_7d": h.signals, "hosts": h.hosts, "per_host_day": (per * 10.0).round() / 10.0,
                "fidelity": f, "verdicts": { "true_positive": tp, "false_positive": fp, "benign": btp },
                "incident_share": if h.signals == 0 { 0.0 } else { h.in_incidents as f64 / h.signals as f64 }, "hidden": h.hidden, "loud_and_wrong": loud_and_wrong(per, f),
            })
        })
        .collect();
    Json(json!({ "rules": out })).into_response()
}

/// `GET /api/xdr/incidents/:id`: an incident's machines, signals and evidence links.
pub async fn incident(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    let c = state.db.tenant_client(&ctx.scope());
    let members: Vec<Member> = c.query("SELECT ?fields FROM pv_incident_members FINAL WHERE incident_id = ? ORDER BY added").bind(&id).fetch_all().await.unwrap_or_default();
    if members.is_empty() {
        return reply(StatusCode::NOT_FOUND, "No such incident");
    }
    let ids: Vec<String> = members.iter().flat_map(|m| m.signal_ids.clone()).collect();
    let sigs = briefs(&c, &ids).await;
    let links: Vec<(String, f32, String, String, String, String)> = c
        .query("SELECT kind, strength, entity, a, b, proof FROM pv_links FINAL WHERE has(?, a) OR has(?, b) LIMIT 500")
        .bind(&ids)
        .bind(&ids)
        .fetch_all()
        .await
        .unwrap_or_default();
    Json(json!({
        "incident_id": id,
        "members": members.into_iter().map(|m| json!({ "entity": m.entity, "trigger": m.trigger, "signals": m.signal_ids, "added": m.added })).collect::<Vec<_>>(),
        "signals": sigs,
        "links": links.into_iter().map(|l| json!({ "kind": l.0, "strength": l.1, "entity": l.2, "a": l.3, "b": l.4, "proof": l.5 })).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w() -> Weights {
        let mut w = Weights { now_s: 100 * 86_400, ..Default::default() };
        w.ip_host.insert("10.0.0.5".into(), "001".into());
        w.host_ips.entry("001".into()).or_default().insert("10.0.0.5".into());
        w.names.insert("001".into(), "pc1".into());
        w.first_seen.insert("001".into(), 0);
        w
    }

    fn siem_row(rule: u32, level: u8, src: &str) -> SiemRow {
        SiemRow {
            id: format!("a{rule}"), timestamp: 1, agent_id: "001".into(), agent_name: "pc1".into(), location: String::new(), rule_id: rule, rule_level: level,
            rule_description: "r".into(), mitre_tactic: "Defense Evasion, Execution".into(), mitre_id: "T1190".into(), src_ip: src.into(), dst_ip: "10.0.0.5".into(), user: "-".into(), process: "C:\\\\x\\\\p.exe".into(),
        }
    }

    #[test]
    fn weights_and_tactics() {
        assert_eq!(norm_tactic("Defense Evasion, Execution"), "defense-evasion");
        assert_eq!(norm_tactic("credential-access"), "credential-access");
        assert_eq!(ndr_tactic("x", &["t:Command and Control".into()]), "command-and-control");
        assert_eq!(ndr_tactic("ET EXPLOIT Apache", &[]), "initial-access");
        assert_eq!(ndr_tactic("dns", &["dns-beaconing".into()]), "command-and-control");
        assert_eq!(ndr_tactic("new", &["new-external-contact".into()]), "");
        assert_eq!(fidelity(0, 0, 0), 1.0);
        assert!(fidelity(0, 50, 0) < 0.05 + 1e-6);
        assert!((fidelity(8, 2, 0) - 10.0 / 12.0).abs() < 1e-6);
        assert_eq!(rarity(0, false), 2.0);
        assert_eq!(rarity(1, false), 1.0);
        assert_eq!(rarity(29, false), 0.2);
        assert_eq!(rarity(0, true), 1.0);
        assert_eq!(siem_base(3), 1.0);
        assert_eq!(siem_base(15), 50.0);
        assert_eq!(ndr_base("INFO"), 0.0);
    }

    #[test]
    fn a_host_signal_is_weighed_and_names_the_other_side() {
        let mut w = w();
        w.exposed.insert("001".into());
        let s = w.siem(&siem_row(100, 10, "203.0.113.9"));
        assert_eq!(s.entity, "001");
        assert_eq!(s.remote, "203.0.113.9", "the host's own address is not the other side");
        assert_eq!(s.process, "C:\\x\\p.exe");
        assert_eq!(s.user, "");
        assert_eq!(s.tactic, "defense-evasion");
        // 25 × fidelity 1 × first seen 2 × criticality 1 × exploit on an exposed machine 1.5
        assert!((s.risk - 75.0).abs() < 1e-4);
        assert_eq!(s.decisive, 0);
    }

    #[test]
    fn decisive_and_exceptions() {
        let mut w = w();
        assert_eq!(w.siem(&siem_row(940112, 12, "")).decisive, 1, "tamper is decisive");
        assert_eq!(w.siem(&siem_row(92213, 15, "")).decisive, 1, "level 15 seen for the first time");
        w.days.insert(("001".into(), "siem:92213".into(), "C:\\x\\p.exe".into()), 3);
        assert_eq!(w.siem(&siem_row(92213, 15, "")).decisive, 0, "level 15 seen on earlier days");
        w.fidelity.insert("siem:940112".into(), (0, 10, 0));
        assert_eq!(w.siem(&siem_row(940112, 12, "")).decisive, 0, "a rule analysts keep calling false is not decisive");
        w.exceptions.push(Exception { id: "x1".into(), rule_key: "siem:100".into(), entity: "001".into(), process: "c:\\X\\P.EXE".into() });
        let s = w.siem(&siem_row(100, 10, ""));
        assert_eq!((s.risk, s.exception_id.as_str()), (0.0, "x1"));
    }

    #[test]
    fn a_network_signal_lands_on_the_bound_machine() {
        let w = w();
        let r = NdrRow { id: "1:abc@5".into(), ts: 5000, community_id: "1:abc".into(), name: "ET TROJAN beacon".into(), src_ip: "10.0.0.5".into(), dst_ip: "198.51.100.7".into(), sev: "CRITICAL".into(), tags: vec![], intel: 0 };
        let s = w.ndr(&r).unwrap();
        assert_eq!((s.entity.as_str(), s.entity_name.as_str(), s.remote.as_str(), s.tactic.as_str()), ("001", "pc1", "198.51.100.7", "command-and-control"));
        assert_eq!(s.decisive, 1);
        let r2 = NdrRow { src_ip: "198.51.100.7".into(), dst_ip: "10.0.0.99".into(), sev: "LOW".into(), ..r };
        let s2 = w.ndr(&r2).unwrap();
        assert_eq!((s2.entity.as_str(), s2.remote.as_str()), ("ip:10.0.0.99", "198.51.100.7"));
        assert!(w.ndr(&NdrRow { sev: "INFO".into(), ..r2 }).is_none());
    }

    #[test]
    fn grouping_ids_and_sql() {
        assert_eq!(group_key("001", ""), "entity:001");
        assert_eq!(group_key("001", "1.2.3.4"), "remote:1.2.3.4");
        assert_eq!(incident_id("t", "remote:1.2.3.4", 5), incident_id("t", "remote:1.2.3.4", 5));
        assert_ne!(incident_id("t", "remote:1.2.3.4", 5), incident_id("u", "remote:1.2.3.4", 5));
        let s = Settings::default();
        assert!(s.check().is_ok());
        let sql = chain_sql(&s.chains[0]);
        assert!(sql.contains("windowFunnel(7200)") && sql.contains("tactic = 'initial-access', tactic = 'execution', tactic = 'command-and-control'") && sql.contains("steps = 3") && sql.contains("base >= 10 AND risk >= 5") && sql.contains("max(ts) >= (toUInt64(toUnixTimestamp(now())) - 7200) * 1000"));
        let seen: HashSet<String> = ["a".to_string(), "b".to_string()].into();
        assert!(already_reported(&["a".into(), "b".into()], &seen));
        assert!(!already_reported(&["a".into(), "c".into()], &seen), "a new signal");
        assert!(!already_reported(&[], &seen));
        let r = risk_sql(&s);
        assert!(r.contains(", 1, 3)") && r.contains("/ 14400000") && r.contains("score >= 100"));
        let bad = Settings { chains: vec![Chain { name: "x".into(), tactics: vec!["a'b".into(), "c".into()], ..Default::default() }], ..Default::default() };
        assert!(bad.check().is_err(), "no quote reaches the SQL");
        assert!(is_virtual_card("vEthernet (WSL)") && !is_virtual_card("Wi-Fi"));
        assert!(loud_and_wrong(30.0, 0.2) && !loud_and_wrong(30.0, 0.5));
    }

    #[test]
    fn headlines() {
        let t = Trigger { kind: "connection".into(), cand_entity: "001".into(), name: "pc1".into(), score: 50.0, ids: vec!["s".into()], critical: true, what: "ET TROJAN x".into(), remote: "1.2.3.4".into() };
        assert_eq!(headline(&t, "pc1", "C:\\w\\powershell.exe").0, "XDR: powershell.exe on pc1 made the connection flagged: ET TROJAN x");
        let r = Trigger { kind: "risk".into(), score: 140.4, ..t };
        assert!(headline(&r, "pc1", "").0.contains("risk 140"));
    }
}
