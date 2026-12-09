//! XDR incidents from evidence (specs/xdr-correlation-and-noise.md, 4.4 to 4.6). A network detection
//! the NDR engine made (`ndr_hits`, medium or worse) becomes an incident only with proof:
//!
//! - **connection**: the host's agent saw the same connection (same Community ID in `siem_events`):
//!   the incident names the machine and the program, and adds that program's host alerts;
//! - **remote party**: the machine on one side has a host alert (level 7+) that names the other side;
//! - **decisive**: a CRITICAL detection on its own (network-only threats, no agent or nothing seen).
//!
//! Same IP and same time alone, or low/info findings, never make an incident (they stay signals).
//! One incident per (machine, attacker, hour): its id is derived from those, so a second detection
//! or a later cycle never duplicates it. Everything is read from ClickHouse (no event windows kept).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::db::ClickHouseIncidentRow;
use crate::AppState;

/// How far apart the network detection and the host's evidence may be.
const WINDOW_MS: u64 = 10 * 60 * 1000;
/// Detections this recent are looked at each cycle.
const RECENT_MIN: u32 = 30;
/// One incident per machine and attacker in this span.
const GROUP_MS: u64 = 60 * 60 * 1000;
/// Network detections from this severity take part (2 medium, 3 high, 4 critical).
const MIN_SEVERITY: u8 = 2;
/// Host alerts from this level count as evidence.
const LEVEL: u8 = 7;
/// The tag of an XDR incident's case (and `xdr:<incident id>`).
pub const XDR_TAG: &str = "xdr-incident";
/// Detections already decided, the most recent ones.
const REMEMBER: usize = 20_000;

/// Spawns the background cross-source correlation worker.
pub fn spawn_corroboration_worker(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(tokio::time::Duration::from_secs(15)).await;
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            if state.db.is_connected() {
                let tenants = crate::predictions::tenant_ids(&state);
                futures_util::StreamExt::for_each_concurrent(futures_util::stream::iter(tenants), crate::TENANTS_AT_ONCE, |t| correlate_tenant(&state, t)).await;
            }
        }
    });
}

#[derive(Debug, Clone, clickhouse::Row, Deserialize)]
pub struct Threat {
    pub id: String,
    pub ts: u64,
    pub signature: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub severity: u8,
    pub community_id: String,
}

/// A host network event (Sysmon 3) with the Community ID of a detection.
#[derive(Debug, Clone, clickhouse::Row, Deserialize)]
pub struct HostConn {
    pub agent_id: String,
    pub ts: u64,
    pub community_id: String,
    pub image: String,
    pub user: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub initiated: u8,
}

#[derive(Debug, Clone, clickhouse::Row, Deserialize)]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub ip: String,
}

#[derive(Debug, Clone, clickhouse::Row, Deserialize)]
pub struct HostAlert {
    pub id: String,
    pub ts: u64,
    pub agent_id: String,
    pub level: u8,
    pub description: String,
    pub full_log: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Connection,
    RemoteParty,
    Decisive,
}

impl Link {
    fn name(self) -> &'static str {
        match self {
            Link::Connection => "connection",
            Link::RemoteParty => "remote-party",
            Link::Decisive => "decisive",
        }
    }
    fn confidence(self) -> u8 {
        match self {
            Link::Connection => 95,
            Link::RemoteParty => 70,
            Link::Decisive => 60,
        }
    }
}

/// What the evidence says about one detection.
#[derive(Debug, Clone)]
pub struct Decision {
    pub link: Link,
    pub agent: Option<Agent>,
    pub host_ip: String,
    pub attacker_ip: String,
    /// the program that made the connection (connection link)
    pub process: String,
    pub user: String,
    /// the host alerts that back it (ids, newest first) and the highest level among them
    pub alerts: Vec<HostAlert>,
}

impl Decision {
    pub fn severity(&self, t: &Threat) -> &'static str {
        let top = self.alerts.iter().map(|a| a.level).max().unwrap_or(0);
        if t.severity >= 4 || top >= 10 { "critical" } else { "high" }
    }
}

/// The file name of a Windows or Unix path, lower case (`C:\x\PowerShell.exe` → `powershell.exe`).
fn file_name(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).trim().to_ascii_lowercase()
}

/// Decides one detection. `conns`: host network events with its Community ID; `agents`: the
/// tenant's machines; `alerts`: recent host alerts (level 7+) of the machines involved.
pub fn decide(t: &Threat, conns: &[HostConn], agents: &[Agent], alerts: &[HostAlert]) -> Option<Decision> {
    if t.severity < MIN_SEVERITY {
        return None;
    }
    let near = |ts: u64| ts.abs_diff(t.ts) <= WINDOW_MS;
    let other = |ip: &str| if ip == t.src_ip { t.dst_ip.clone() } else { t.src_ip.clone() };

    // connection: the agent saw this very connection
    if let Some(c) = conns.iter().filter(|c| c.community_id == t.community_id && near(c.ts)).min_by_key(|c| c.ts.abs_diff(t.ts)) {
        let agent = agents.iter().find(|a| a.id == c.agent_id).cloned();
        // the host's side: its own address if it is one of the two, else the side Sysmon calls local
        let host_ip = agent.as_ref().map(|a| a.ip.clone()).filter(|ip| *ip == t.src_ip || *ip == t.dst_ip).unwrap_or_else(|| if c.initiated == 1 { c.src_ip.clone() } else { c.dst_ip.clone() });
        let prog = file_name(&c.image);
        let mut ev: Vec<HostAlert> = alerts.iter().filter(|a| a.agent_id == c.agent_id && near(a.ts) && !prog.is_empty() && a.full_log.to_ascii_lowercase().contains(&prog)).cloned().collect();
        ev.sort_by(|a, b| b.ts.cmp(&a.ts));
        return Some(Decision { link: Link::Connection, agent, attacker_ip: other(&host_ip), host_ip, process: c.image.clone(), user: c.user.clone(), alerts: ev });
    }

    // remote party: a machine on one side has a host alert naming the other side
    for a in agents.iter().filter(|a| !a.ip.is_empty() && (a.ip == t.src_ip || a.ip == t.dst_ip)) {
        let attacker = other(&a.ip);
        let mut ev: Vec<HostAlert> = alerts.iter().filter(|h| h.agent_id == a.id && near(h.ts) && h.level >= LEVEL && !attacker.is_empty() && h.full_log.contains(&attacker)).cloned().collect();
        if !ev.is_empty() {
            ev.sort_by(|x, y| y.ts.cmp(&x.ts));
            return Some(Decision { link: Link::RemoteParty, agent: Some(a.clone()), host_ip: a.ip.clone(), attacker_ip: attacker, process: String::new(), user: String::new(), alerts: ev });
        }
    }

    // decisive: critical on its own; the machine when an agent has one of the addresses
    if t.severity >= 4 {
        let agent = agents.iter().find(|a| !a.ip.is_empty() && (a.ip == t.src_ip || a.ip == t.dst_ip)).cloned();
        let host_ip = agent.as_ref().map(|a| a.ip.clone()).unwrap_or_else(|| if is_private(&t.src_ip) || !is_private(&t.dst_ip) { t.src_ip.clone() } else { t.dst_ip.clone() });
        return Some(Decision { link: Link::Decisive, agent, attacker_ip: other(&host_ip), host_ip, process: String::new(), user: String::new(), alerts: Vec::new() });
    }
    None
}

pub(crate) fn is_private(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => v.is_private() || v.is_loopback() || v.is_link_local(),
        Ok(std::net::IpAddr::V6(v)) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => false,
    }
}

/// The incident of a machine and an attacker in one hour: the same inputs give the same id.
pub fn incident_id(tenant: &str, host: &str, attacker: &str, ts: u64) -> String {
    let h = Sha256::digest(format!("{tenant}|{host}|{attacker}|{}", ts / GROUP_MS).as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    uuid::Uuid::from_bytes(b).to_string()
}

fn seen() -> &'static Mutex<(HashSet<String>, VecDeque<String>)> {
    static S: std::sync::OnceLock<Mutex<(HashSet<String>, VecDeque<String>)>> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

fn remember(id: &str) {
    let mut s = seen().lock().unwrap();
    if s.0.insert(id.to_string()) {
        s.1.push_back(id.to_string());
        if s.1.len() > REMEMBER {
            if let Some(old) = s.1.pop_front() {
                s.0.remove(&old);
            }
        }
    }
}

/// The NDR engine's detections of the last minutes, medium or worse: a hit has no id of its own,
/// so its Community ID and time name it; its name is its first Sigma rule or tag. Filtered in an
/// inner query: the output column `severity` (a number) would otherwise replace the table's text
/// `severity` in the WHERE clause.
const THREATS_SQL: &str = "SELECT concat(community_id, '@', toString(toUnixTimestamp(timestamp))) AS id, toUInt64(toUnixTimestamp(timestamp)) * 1000 AS ts, \
     if(notEmpty(sigma_hits), sigma_hits[1], if(notEmpty(tags), tags[1], 'NDR detection')) AS signature, src_ip, dst_ip, \
     toUInt8(multiIf(sev = 'CRITICAL', 4, sev = 'HIGH', 3, sev = 'MEDIUM', 2, 1)) AS severity, community_id \
     FROM (SELECT timestamp, community_id, sigma_hits, tags, src_ip, dst_ip, upper(severity) AS sev FROM ndr_hits \
           WHERE timestamp >= now() - toIntervalMinute(?) AND upper(severity) IN ('MEDIUM', 'HIGH', 'CRITICAL')) ORDER BY timestamp LIMIT 2000";

const CONNS_SQL: &str = "SELECT agent_id, timestamp AS ts, community_id, JSONExtractString(message, 'win', 'eventdata', 'image') AS image, \
     JSONExtractString(message, 'win', 'eventdata', 'user') AS user, JSONExtractString(message, 'win', 'eventdata', 'sourceIp') AS src_ip, \
     JSONExtractString(message, 'win', 'eventdata', 'destinationIp') AS dst_ip, toUInt8(JSONExtractString(message, 'win', 'eventdata', 'initiated') = 'true') AS initiated \
     FROM siem_events WHERE has(?, community_id) AND timestamp >= ? LIMIT 5000";

const AGENTS_SQL: &str = "SELECT id, name, ip FROM siem_agents FINAL WHERE notEmpty(ip) LIMIT 100000";

const ALERTS_SQL: &str = "SELECT id, timestamp AS ts, agent_id, rule_level AS level, rule_description AS description, substring(full_log, 1, 8000) AS full_log \
     FROM siem_alerts WHERE has(?, agent_id) AND timestamp >= ? AND rule_level >= ? ORDER BY timestamp DESC LIMIT 5000";

async fn correlate_tenant(state: &AppState, tenant: String) {
    // replaced by the XDR engine (xdr_engine.rs) for clients that have it on
    if crate::xdr_engine::enabled(state, &tenant).await {
        return;
    }
    let client = state.db.tenant_client(&tenant);
    let threats = match client.query(THREATS_SQL).bind(RECENT_MIN).fetch_all::<Threat>().await {
        Ok(t) => t,
        // a tenant without the NDR tables has nothing to correlate; anything else is a fault to see
        Err(e) => {
            if !e.to_string().contains("UNKNOWN_TABLE") && !e.to_string().contains("doesn't exist") {
                warn!("XDR correlation of {tenant}: network detections not read: {e}");
            }
            return;
        }
    };
    let threats: Vec<Threat> = {
        let s = seen().lock().unwrap();
        threats.into_iter().filter(|t| !s.0.contains(&t.id)).collect()
    };
    if threats.is_empty() {
        return;
    }
    let from = threats.iter().map(|t| t.ts).min().unwrap_or(0).saturating_sub(WINDOW_MS);
    let cids: Vec<String> = threats.iter().map(|t| t.community_id.clone()).filter(|c| c.starts_with("1:")).collect::<HashSet<_>>().into_iter().collect();
    let conns: Vec<HostConn> = if cids.is_empty() { Vec::new() } else { client.query(CONNS_SQL).bind(&cids).bind(from).fetch_all().await.unwrap_or_default() };
    let agents: Vec<Agent> = client.query(AGENTS_SQL).fetch_all().await.unwrap_or_default();
    // host alerts only of the machines a detection involves
    let ips: HashSet<&str> = threats.iter().flat_map(|t| [t.src_ip.as_str(), t.dst_ip.as_str()]).collect();
    let mut involved: HashSet<String> = agents.iter().filter(|a| ips.contains(a.ip.as_str())).map(|a| a.id.clone()).collect();
    involved.extend(conns.iter().map(|c| c.agent_id.clone()));
    let involved: Vec<String> = involved.into_iter().collect();
    let alerts: Vec<HostAlert> = if involved.is_empty() { Vec::new() } else { client.query(ALERTS_SQL).bind(&involved).bind(from).bind(LEVEL).fetch_all().await.unwrap_or_default() };

    // one incident per (machine, attacker, hour) in this cycle; the store is checked once per id
    let mut made: HashMap<String, ()> = HashMap::new();
    for t in &threats {
        remember(&t.id);
        let Some(d) = decide(t, &conns, &agents, &alerts) else { continue };
        let host = d.agent.as_ref().map(|a| a.id.clone()).unwrap_or_else(|| d.host_ip.clone());
        let id = incident_id(&tenant, &host, &d.attacker_ip, t.ts);
        if made.insert(id.clone(), ()).is_some() {
            continue;
        }
        let have: u64 = client.query("SELECT count() FROM xdr_incidents WHERE incident_id = ?").bind(&id).fetch_one().await.unwrap_or(0);
        if have > 0 {
            continue;
        }
        open_incident(state, &tenant, id, t, &d).await;
    }
}

async fn open_incident(state: &AppState, tenant: &str, id: String, t: &Threat, d: &Decision) {
    let name = d.agent.as_ref().map(|a| a.name.clone()).unwrap_or_else(|| d.host_ip.clone());
    let prog = file_name(&d.process);
    let what = match d.link {
        Link::Connection => format!("{} on {} made the connection flagged: {}", if prog.is_empty() { "a program".into() } else { prog.clone() }, name, t.signature),
        Link::RemoteParty => format!("{} alert names {}; network: {}", name, d.attacker_ip, t.signature),
        Link::Decisive => format!("{}: {}", name, t.signature),
    };
    let first = d.alerts.first();
    let evidence = serde_json::json!({
        "link": d.link.name(),
        "network": {"id": t.id, "signature": t.signature, "src_ip": t.src_ip, "dst_ip": t.dst_ip, "severity": t.severity, "community_id": t.community_id},
        "process": d.process, "user": d.user,
        "host_alerts": d.alerts.iter().take(20).map(|a| serde_json::json!({"id": a.id, "level": a.level, "description": a.description, "ts": a.ts})).collect::<Vec<_>>(),
    });
    let inc = ClickHouseIncidentRow {
        incident_id: id.clone(),
        timestamp: Utc::now().timestamp_millis().max(0) as u64,
        title: format!("XDR: {what}"),
        severity: d.severity(t).into(),
        host_ip: d.host_ip.clone(),
        agent_id: d.agent.as_ref().map(|a| a.id.clone()).unwrap_or_default(),
        agent_name: name.clone(),
        attacker_ip: d.attacker_ip.clone(),
        ndr_threat_id: t.id.clone(),
        siem_alert_id: first.map(|a| a.id.clone()).unwrap_or_default(),
        ndr_signature: t.signature.clone(),
        siem_rule_description: first.map(|a| a.description.clone()).unwrap_or_default(),
        status: "open".into(),
        link: d.link.name().into(),
        confidence: d.link.confidence(),
        process: d.process.clone(),
        evidence: evidence.to_string(),
    };
    state.db.insert_incident(tenant, &inc).await;
    // worked and closed like every case: the XDR queue shows the case's status
    let mut ids = vec![t.id.clone()];
    ids.extend(d.alerts.iter().take(20).map(|a| a.id.clone()));
    let description = match d.link {
        Link::Connection => format!(
            "The network detection \"{}\" ({} → {}) is on a connection that {} on {} opened{}. {} host alert(s) of that program within {} minutes.",
            t.signature, t.src_ip, t.dst_ip, if d.process.is_empty() { "a program" } else { &d.process }, name,
            if d.user.is_empty() { String::new() } else { format!(" as {}", d.user) }, d.alerts.len(), WINDOW_MS / 60_000
        ),
        Link::RemoteParty => format!(
            "The network detection \"{}\" involves {} and {}; {} host alert(s) on {} name {} within {} minutes.",
            t.signature, d.host_ip, d.attacker_ip, d.alerts.len(), name, d.attacker_ip, WINDOW_MS / 60_000
        ),
        Link::Decisive => format!("Critical network detection \"{}\" ({} → {}); no host evidence yet.", t.signature, t.src_ip, t.dst_ip),
    };
    let case = crate::ndr_incidents::NewCase {
        title: inc.title.clone(),
        description,
        severity: if inc.severity == "critical" { "CRITICAL" } else { "HIGH" },
        src_ip: &inc.attacker_ip,
        dst_ip: &inc.host_ip,
        community_id: &t.community_id,
        hit_ids: &ids,
        tags: vec![XDR_TAG.to_string(), format!("xdr:{id}"), format!("xdr-link:{}", d.link.name())],
    };
    if let Err(e) = crate::ndr_incidents::open_case(state, tenant, case).await {
        warn!("XDR incident {id} of {tenant}: case not opened: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000_000;

    fn threat(sev: u8, src: &str, dst: &str, cid: &str) -> Threat {
        Threat { id: format!("{cid}@1"), ts: T0, signature: "ET TROJAN beacon".into(), src_ip: src.into(), dst_ip: dst.into(), severity: sev, community_id: cid.into() }
    }
    fn agent(id: &str, ip: &str) -> Agent {
        Agent { id: id.into(), name: format!("pc-{id}"), ip: ip.into() }
    }
    fn alert(id: &str, agent: &str, level: u8, log: &str, ts: u64) -> HostAlert {
        HostAlert { id: id.into(), ts, agent_id: agent.into(), level, description: format!("rule {id}"), full_log: log.into() }
    }
    fn conn(agent: &str, cid: &str, image: &str) -> HostConn {
        HostConn { agent_id: agent.into(), ts: T0 + 2_000, community_id: cid.into(), image: image.into(), user: "CORP\\ann".into(), src_ip: "10.0.0.5".into(), dst_ip: "203.0.113.9".into(), initiated: 1 }
    }

    #[test]
    fn the_same_connection_names_the_machine_and_the_program_and_its_alerts() {
        let t = threat(3, "10.0.0.5", "203.0.113.9", "1:abc=");
        let agents = [agent("001", "10.0.0.5")];
        let alerts = [
            alert("a1", "001", 10, r"Image: C:\Users\ann\AppData\Local\Temp\PowerShell.exe -enc ...", T0 - 60_000),
            alert("a2", "001", 12, "taskhost.exe", T0), // another program: not evidence
        ];
        let d = decide(&t, &[conn("001", "1:abc=", r"C:\Users\ann\AppData\Local\Temp\powershell.exe")], &agents, &alerts).unwrap();
        assert_eq!(d.link, Link::Connection);
        assert_eq!(d.agent.as_ref().unwrap().id, "001");
        assert_eq!((d.host_ip.as_str(), d.attacker_ip.as_str()), ("10.0.0.5", "203.0.113.9"));
        assert_eq!(d.alerts.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["a1"]);
        assert_eq!(d.severity(&t), "critical", "a level 10 alert of the program");
    }

    #[test]
    fn same_ip_and_time_alone_or_a_low_finding_make_no_incident() {
        let agents = [agent("001", "10.0.0.5")];
        // a high host alert at the same time that does not name the other side (today's false incidents)
        let alerts = [alert("a1", "001", 12, "Sysmon - Suspicious Process - taskhost.exe", T0)];
        assert!(decide(&threat(3, "172.25.86.150", "10.0.0.5", "1:x="), &[], &agents, &alerts).is_none());
        // a low/info finding (mid-stream, new external contact) never takes part
        assert!(decide(&threat(1, "10.0.0.5", "203.0.113.9", "1:y="), &[conn("001", "1:y=", "powershell.exe")], &agents, &alerts).is_none());
    }

    #[test]
    fn a_host_alert_naming_the_other_side_links_by_remote_party() {
        let agents = [agent("001", "10.0.0.5")];
        let alerts = [alert("a1", "001", 8, "Failed logon from 203.0.113.9", T0 + 120_000), alert("old", "001", 8, "203.0.113.9", T0 - WINDOW_MS - 1)];
        let d = decide(&threat(2, "203.0.113.9", "10.0.0.5", "1:z="), &[], &agents, &alerts).unwrap();
        assert_eq!(d.link, Link::RemoteParty);
        assert_eq!(d.attacker_ip, "203.0.113.9");
        assert_eq!(d.alerts.len(), 1, "the alert outside the window is not evidence");
        assert_eq!(d.severity(&threat(2, "", "", "")), "high");
    }

    #[test]
    fn a_critical_detection_is_decisive_on_its_own_and_finds_its_machine() {
        let d = decide(&threat(4, "10.0.0.5", "203.0.113.9", "1:c="), &[], &[agent("001", "10.0.0.5")], &[]).unwrap();
        assert_eq!((d.link, d.agent.unwrap().id.as_str(), d.attacker_ip.as_str()), (Link::Decisive, "001", "203.0.113.9"));
        // no agent: the private side is the machine
        let d = decide(&threat(4, "203.0.113.9", "172.25.86.150", "1:c="), &[], &[], &[]).unwrap();
        assert_eq!((d.host_ip.as_str(), d.attacker_ip.as_str()), ("172.25.86.150", "203.0.113.9"));
    }

    #[test]
    fn one_incident_per_machine_attacker_and_hour() {
        assert_eq!(incident_id("acm", "001", "203.0.113.9", T0), incident_id("acm", "001", "203.0.113.9", T0 + 60_000));
        assert_ne!(incident_id("acm", "001", "203.0.113.9", T0), incident_id("acm", "001", "198.51.100.1", T0));
        assert_ne!(incident_id("acm", "001", "203.0.113.9", T0), incident_id("other", "001", "203.0.113.9", T0));
    }

    #[test]
    fn file_name_of_a_path() {
        assert_eq!(file_name(r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"), "powershell.exe");
        assert_eq!(file_name("/usr/bin/curl"), "curl");
    }
}
