//! The agent calls, the same for gRPC and HTTPS. Keepalives and events touch memory and the engine
//! link only: provigil-db and ClickHouse work is queued for the background, bounded.

use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use provigil_agent_server::{agent_config, agent_state, commands as cmd, engine, published, tls};
use serde_json::{json, Value};
use provigil_ipc::queue::ids as queues;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::agents::{AgentRt, Agents};
use crate::cache::{Authed, Cache, Registered};
use crate::engine_link::EngineLink;
use crate::queue::{now_ms, Queue};
use crate::settings::Settings;
use crate::stats::Stats;
use crate::upstream::Upstream;

/// provigil-db work waiting at most.
pub const JOBS_MAX: usize = 10_000;
/// Full inventories waiting at most: each holds the whole list (hundreds of KiB), so 10,000
/// would be gigabytes; beyond this the agent keeps it (503) and sends it again.
pub const INVENTORIES_MAX: usize = 256;

/// A refusal: the status and why.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Refuse(pub u16, pub &'static str);

pub enum Job {
    Keepalive { id: String, tenant: String, name: String, groups: String, body: Value },
    Stopped { id: String, name: String, ip: String },
    Inventory { id: String, tenant: String, items: Vec<Value> },
}

pub struct Gw {
    pub s: Settings,
    pub stats: Arc<Stats>,
    pub cache: Cache,
    pub queue: Arc<Queue>,
    pub agents: Agents,
    pub engine: Arc<EngineLink>,
    pub up: Upstream,
    pub jobs: mpsc::Sender<Job>,
    /// One per provigil-db connection for inventories ([`lane`]).
    pub inventory: Vec<mpsc::Sender<Job>>,
    pub started_ms: u64,
    pub stopping: std::sync::atomic::AtomicBool,
    pub limits: crate::limits::Limits,
}

impl Gw {
    /// Counts a 429 or 503 by its reason.
    pub fn refuse(&self, r: Refuse) -> Refuse {
        if matches!(r.0, 429 | 503) {
            self.stats.refused(r.1, now_ms());
        }
        r
    }

    /// The engine takes events for these queues now (a queue filling up holds back only its own).
    fn engine_open<'a>(&self, queues: impl IntoIterator<Item = &'a str>) -> Result<(), Refuse> {
        if !self.engine.running.load(Relaxed) {
            return Err(self.refuse(Refuse(503, "engine_down")));
        }
        if !self.engine.open_for(queues) {
            return Err(self.refuse(Refuse(429, "engine_behind")));
        }
        Ok(())
    }
}

/// The manager-added labels (R32): as the engine puts them on the agent's alerts.
fn manager_labels(gw: &Gw, version: Option<&str>) -> Vec<(String, String)> {
    let mut l = vec![("_manager_hostname".to_string(), sysinfo::System::host_name().unwrap_or_default()), ("_node_name".to_string(), gw.s.node_name.clone())];
    if let Some(v) = version {
        l.push(("_agent_version".to_string(), v.to_string()));
    }
    l
}

/// The background writer of keepalive state; one at a time keeps provigil-db's order.
pub async fn state_worker(gw: Arc<Gw>, mut rx: mpsc::Receiver<Job>) {
    while let Some(job) = rx.recv().await {
        match job {
            Job::Keepalive { id, tenant, name, groups, body } => {
                let version = agent_state::clean_version(body["version"].as_str());
                agent_state::labels(&id, &body, &manager_labels(&gw, version.as_deref())).await;
                if let Some(applied) = body["group_config_version"].as_str() {
                    let os = gw.cache.registered(&id).map(|r| r.os_type.clone()).unwrap_or_default();
                    let current = gw.agents.get(&id).group_version(now_ms(), || settings(&gw, &tenant, &name, &groups, &os)["version"].as_str().unwrap_or_default().to_string());
                    agent_state::group_config(&id, current == applied).await;
                }
            }
            Job::Stopped { id, name, ip } => {
                agent_state::stopped(&id).await;
                // what the engine's rule on a stopped agent reads
                let message = format!("ossec: Agent stopped: '{name}->{ip}'.");
                if let Some(d) = engine::source(&id, &name, &ip).and_then(|s| engine::datagram(gw.s.sender, &s, queues::LOCALFILE, "ossec", &message)) {
                    if let Err(e) = gw.engine.send(&gw.stats, &[d]).await {
                        warn!("agent {id}: \"agent stopped\" not sent to the engine: {e}");
                    }
                }
            }
            Job::Inventory { .. } => {}
        }
    }
}

/// The lane of an agent's inventories: always the same for one agent.
pub fn lane(agent_id: &str, lanes: usize) -> usize {
    agent_id.parse::<usize>().unwrap_or_else(|_| agent_id.bytes().map(usize::from).sum()) % lanes.max(1)
}

/// Copies of full inventories on their way to siem-api at most.
const COPIES: usize = 16;

/// The background writer of inventories, on its own connection. A full inventory then also goes
/// to siem-api's event store (the agent's inventory page reads the latest there); provigil-db
/// holds the inventory itself, so a copy siem-api cannot take now is counted and skipped.
pub async fn inventory_worker(gw: Arc<Gw>, mut rx: mpsc::Receiver<Job>) {
    static COPYING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(COPIES);
    while let Some(job) = rx.recv().await {
        let Job::Inventory { id, tenant, items } = job else { continue };
        agent_state::store(&id, &items).await;
        let full: Vec<Value> = items.into_iter().filter(|i| kind_of(i) == Some("system_inventory")).collect();
        if full.is_empty() {
            continue;
        }
        let Ok(permit) = COPYING.try_acquire() else {
            gw.stats.c.inventory_copies_skipped.fetch_add(1, Relaxed);
            continue;
        };
        let gw = gw.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match gw.up.events(&id, &tenant, &full).await {
                Ok(()) => gw.stats.c.events_forwarded.fetch_add(1, Relaxed),
                Err(_) => gw.stats.c.inventory_copies_skipped.fetch_add(1, Relaxed),
            };
        });
    }
}

/// An agent's keepalive: the commands to give it, as JSON text.
pub fn keepalive(gw: &Gw, a: &Authed, rt: &Arc<AgentRt>, body: &[u8]) -> Result<Vec<String>, Refuse> {
    if body.is_empty() {
        return Err(Refuse(400, "empty"));
    }
    gw.stats.c.keepalives_received.fetch_add(1, Relaxed);
    rt.keepalives.fetch_add(1, Relaxed);
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    let mut commands = gw.queue.take(&a.id);
    rt.commands.fetch_add(commands.len() as u64, Relaxed);
    if !rt.marked.swap(true, Relaxed) {
        gw.queue.mark_protocol(&a.id, if rt.protocol.load(Relaxed) == 1 { "grpc" } else { "https" });
    }
    if let Some(ip) = v["agent_ip"].as_str().filter(|i| i.parse::<std::net::IpAddr>().is_ok()) {
        let mut stored = rt.ip.lock().unwrap();
        if *stored != ip {
            *stored = ip.to_string();
        }
    }
    let version = agent_state::clean_version(v["version"].as_str());
    if version.is_some() {
        *rt.version.lock().unwrap() = version;
    }
    if v["status"] == "stopping" {
        let ip = rt.ip.lock().unwrap().clone();
        let job = Job::Stopped { id: a.id.clone(), name: a.reg.name.clone(), ip: if ip.is_empty() { "any".into() } else { ip } };
        if gw.jobs.try_send(job).is_err() {
            gw.stats.c.state_jobs_dropped.fetch_add(1, Relaxed);
        }
        return Ok(commands);
    }
    rt.seen.store(true, Relaxed);
    if v["fim_state_wanted"] == true && agent_state::fim_slot(&a.tenant, &a.id, Instant::now(), gw.s.fim_slots()) {
        commands.push(json!({ "type": "fim_state_allowed" }).to_string());
    }
    if v.is_object() {
        let job = Job::Keepalive { id: a.id.clone(), tenant: a.tenant.clone(), name: a.reg.name.clone(), groups: a.reg.groups.clone(), body: v };
        // the next keepalive brings the same state again
        if gw.jobs.try_send(job).is_err() {
            gw.stats.c.keepalives_coalesced.fetch_add(1, Relaxed);
        }
    }
    Ok(commands)
}

/// A collector agent's events from other computers (provigil-agent collector.rs): to siem-api.
const FORWARDED_WINDOWS: &str = "forwarded_windows";
const FORWARDED_SYSLOG: &str = "forwarded_syslog";

/// The kinds that go to the engine.
fn to_engine(kind: Option<&str>, i: &Value) -> bool {
    matches!(kind, Some("windows_eventchannel" | "logfile" | "command" | "rootcheck" | "fim" | "registry")) || (kind == Some("sca") && i.get("message").is_some_and(Value::is_string))
}

fn kind_of(i: &Value) -> Option<&str> {
    i.get("event_type").or(i.get("type")).and_then(Value::as_str)
}

/// One event as the engine's message, `None` when it cannot be one.
fn engine_message(i: &Value) -> Option<(u8, String, String)> {
    let kind = kind_of(i);
    if matches!(kind, Some("fim" | "registry")) {
        return Some((queues::SYSCHECK, "syscheck".into(), agent_state::syscheck_message(i)?));
    }
    let q = match kind {
        Some("windows_eventchannel") => queues::WIN_EVT,
        Some("rootcheck") => queues::ROOTCHECK,
        Some("sca") => queues::SCA,
        _ => queues::LOCALFILE,
    };
    let mut text = ruleset_text(i["message"].as_str()?);
    if q == queues::WIN_EVT {
        text = fit_event_values(&text);
    }
    Some((q, i["location"].as_str().filter(|l| !l.is_empty())?.to_string(), text))
}

/// The longest single value (the text between two tags) of a Windows event the engine gets:
/// its XML reader refuses an event with a value over 20,480 bytes, which would then go through
/// without its fields, unchecked by the rules (a long encoded command line, for example).
const EVENT_VALUE_MAX: usize = 16 * 1024;
const CUT_MARK: &str = "...(truncated)";

/// A Windows event payload (`{"Message":..,"Event":"<Event>..</Event>"}`) with every value of
/// its XML longer than [`EVENT_VALUE_MAX`] cut there; anything else unchanged.
fn fit_event_values(payload: &str) -> String {
    if payload.len() <= EVENT_VALUE_MAX {
        return payload.to_string();
    }
    let Ok(Value::Object(mut v)) = serde_json::from_str::<Value>(payload) else { return payload.to_string() };
    let Some(xml) = v.get("Event").and_then(Value::as_str) else { return payload.to_string() };
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut cut = false;
    // values are the text after a '>' up to the next '<'
    while let Some(gt) = rest.find('>') {
        out.push_str(&rest[..=gt]);
        rest = &rest[gt + 1..];
        let end = rest.find('<').unwrap_or(rest.len());
        let value = &rest[..end];
        if value.len() > EVENT_VALUE_MAX {
            let mut at = value.floor_char_boundary(EVENT_VALUE_MAX);
            // never split an entity such as &amp;
            if let Some(amp) = value[..at].rfind('&') {
                if !value[amp..at].contains(';') {
                    at = amp;
                }
            }
            out.push_str(&value[..at]);
            out.push_str(CUT_MARK);
            cut = true;
        } else {
            out.push_str(value);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    if !cut {
        return payload.to_string();
    }
    v.insert("Event".into(), Value::String(out));
    // the order the agent writes: Message first
    let js = |x: &Value| x.to_string();
    match v.get("Message") {
        Some(m) => format!("{{\"Message\":{},\"Event\":{}}}", js(m), js(&v["Event"])),
        None => format!("{{\"Event\":{}}}", js(&v["Event"])),
    }
}

/// The ProVigil agent's own texts in the form the current ruleset's decoders read (its command
/// output and buffer-state rules); other messages unchanged.
fn ruleset_text(m: &str) -> String {
    if let Some(rest) = m.strip_prefix("provigil: output: ") {
        format!("ossec: output: {rest}")
    } else if let Some(rest) = m.strip_prefix("provigil: Agent buffer: ") {
        format!("wazuh: Agent buffer: {rest}")
    } else {
        m.to_string()
    }
}

/// A batch of an agent's events: how many it was. A refusal means nothing of the batch reached
/// the engine: what can refuse comes first, the hand-off last.
pub async fn events(gw: &Gw, a: &Authed, rt: &Arc<AgentRt>, batch_id: &str, mut items: Vec<Value>) -> Result<u32, Refuse> {
    let total = items.len() as u32;
    if items.is_empty() {
        return Err(Refuse(400, "empty"));
    }
    // one agent per request: the id comes from the key, the body's tenant is ignored
    for i in items.iter_mut() {
        match i["agent"]["id"].as_str().or(i["agent_id"].as_str()) {
            Some(id) if id != a.id && id.parse::<u32>().ok() != a.id.parse::<u32>().ok() => return Err(Refuse(400, "another_agent")),
            Some(_) => {}
            None if i.is_object() => i["agent"] = json!({ "id": a.id, "name": a.reg.name }),
            None => return Err(Refuse(400, "not_an_event")),
        }
    }
    gw.stats.c.events_received.fetch_add(total as u64, Relaxed);
    rt.events.fetch_add(total as u64, Relaxed);
    rt.spend(items.len());
    // data of an unlicensed module is accepted (the agent does not resend it) and dropped
    let (siem, edr) = gw.cache.modules_of(&a.tenant);
    if !siem || !edr {
        items.retain(|i| licensed_event(i, siem, edr));
        if items.is_empty() {
            return Ok(total);
        }
    }
    let queues: Vec<&str> = items.iter().filter(|i| to_engine(kind_of(i), i)).map(|i| engine::queue_of(kind_of(i))).collect();
    if !queues.is_empty() {
        gw.engine_open(queues)?;
    }
    let Some(taking) = rt.take_batch(batch_id) else {
        gw.stats.c.batches_repeated.fetch_add(1, Relaxed);
        return Ok(total);
    };

    let (mut baseline, mut ar, mut engine_items, mut inventory, mut other, mut forwarded) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for i in items {
        match kind_of(&i) {
            Some("fim_state") => baseline.push(i),
            Some("ar_log") => ar.extend(i["log"].as_str().filter(|l| !l.trim().is_empty()).map(str::to_string)),
            Some("system_inventory" | "system_inventory_delta") => inventory.push(i),
            Some(FORWARDED_WINDOWS | FORWARDED_SYSLOG) => forwarded.push(i),
            k if to_engine(k, &i) => engine_items.push(i),
            _ => other.push(i),
        }
    }

    for i in &baseline {
        if !agent_state::store_fim_state(&a.id, i).await {
            return Err(gw.refuse(Refuse(503, "provigil_db")));
        }
        gw.stats.c.baseline_rows_stored.fetch_add(i["entries"].as_array().map_or(0, Vec::len) as u64, Relaxed);
        if i["last"] == true {
            agent_state::fim_slot_free(&a.tenant, &a.id);
        }
    }
    let ip = rt.ip.lock().unwrap().clone();
    if !ar.is_empty() {
        gw.up.ar_log(&a.id, &a.tenant, &a.reg.name, &ip, &ar).await.map_err(|e| gw.refuse(api_refused(e)))?;
    }
    if !other.is_empty() {
        gw.up.events(&a.id, &a.tenant, &other).await.map_err(|e| gw.refuse(api_refused(e)))?;
        gw.stats.c.events_forwarded.fetch_add(other.len() as u64, Relaxed);
    }
    if !forwarded.is_empty() {
        rt.collector.store(true, Relaxed);
        gw.up.forwarded(&a.id, &a.tenant, &a.reg.name, &forwarded).await.map_err(|e| gw.refuse(api_refused(e)))?;
        gw.stats.c.events_forwarded.fetch_add(forwarded.len() as u64, Relaxed);
    }
    if !inventory.is_empty() {
        let n = inventory.len() as u64;
        if gw.inventory[lane(&a.id, gw.inventory.len())].try_send(Job::Inventory { id: a.id.clone(), tenant: a.tenant.clone(), items: inventory }).is_err() {
            return Err(gw.refuse(Refuse(503, "backlog")));
        }
        gw.stats.c.inventories_queued.fetch_add(n, Relaxed);
    }

    let source = engine::source(&a.id, &a.reg.name, &ip).ok_or(Refuse(400, "agent_id"))?;
    let mut datagrams = Vec::with_capacity(engine_items.len());
    for i in &engine_items {
        let Some((q, location, message)) = engine_message(i) else {
            gw.stats.c.events_unusable.fetch_add(1, Relaxed);
            continue;
        };
        // no batch is refused forever for one event: it alone is dropped
        match (message.len() + location.len() < engine::MAX_MESSAGE - 512).then(|| engine::datagram(gw.s.sender, &source, q, &location, &message)).flatten() {
            Some(d) => datagrams.push(d),
            None => {
                gw.stats.c.events_too_large.fetch_add(1, Relaxed);
                warn!("agent {}: event of {} bytes too large for the engine, dropped", a.id, message.len());
            }
        }
    }
    if !engine_items.is_empty() {
        gw.engine.send(&gw.stats, &datagrams).await.map_err(|_| gw.refuse(Refuse(503, "engine_send")))?;
        agent_state::watch_sca(&a.id, &engine_items);
    }
    taking.taken();
    Ok(total)
}

fn api_refused((code, _): (u16, String)) -> Refuse {
    Refuse(code, "api_down")
}

/// An agent's result: stored by command id, for that agent's commands only.
pub fn result(gw: &Gw, a: &Authed, rt: &AgentRt, body: &Value) -> Result<(), Refuse> {
    info!(agent_id = %a.id, result = %body, "Command result");
    rt.results.fetch_add(1, Relaxed);
    let Some(id) = body["command_id"].as_str() else { return Ok(()) };
    match gw.queue.result(&a.id, id, body) {
        Ok(true) => Ok(()),
        Ok(false) => {
            gw.stats.c.results_unknown.fetch_add(1, Relaxed);
            Ok(())
        }
        Err(()) => Err(gw.refuse(Refuse(503, "backlog"))),
    }
}

/// An enrollment, forwarded to siem-api: the agent can use its key at once on this gateway.
pub async fn enroll(gw: &Gw, body: &Value, tenant_key: &str, peer: &str) -> Result<Value, (u16, String)> {
    let v = gw.up.enroll(body, tenant_key, peer).await?;
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    if !s("agent_id").is_empty() && !s("raw_key").is_empty() {
        gw.cache.learn(&s("agent_id"), &s("raw_key"), Registered { name: s("agent_name"), tenant: s("tenant_id"), groups: s("groups"), os_type: body["os_type"].as_str().unwrap_or_default().to_string(), ..Default::default() });
    }
    Ok(v)
}

/// `{"version", "config"}`.
pub fn config(gw: &Gw, a: &Authed) -> Result<Value, Refuse> {
    Ok(settings(gw, &a.tenant, &a.reg.name, &a.reg.groups, &a.reg.os_type))
}

/// `tls::reachable_hosts`, read again at most once a minute (every agent's settings ask).
fn reachable_hosts(_: &[String]) -> Vec<String> {
    static SEEN: std::sync::Mutex<Option<(std::time::Instant, Vec<String>)>> = std::sync::Mutex::new(None);
    let mut seen = SEEN.lock().unwrap();
    match &*seen {
        Some((at, h)) if at.elapsed().as_secs() < 60 => h.clone(),
        _ => seen.insert((std::time::Instant::now(), tls::reachable_hosts(&[]))).1.clone(),
    }
}

/// The names sent to agents: with declared public names (`GATEWAY_PUBLIC_HOSTS`: a cloud or NAT
/// gateway) only those, as this machine's own addresses would point agents at hosts on the
/// customer's network; else every name and address others reach this machine by (`all`).
fn fallback_hosts(public: &[String], all: fn(&[String]) -> Vec<String>) -> Vec<String> {
    let declared: Vec<String> = public.iter().map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).collect();
    if declared.is_empty() { all(&[]) } else { declared }
}

/// `https://host:port` for each of `hosts` but this machine's loopback names, names first (they
/// follow the server when its address changes), then addresses.
fn own_urls(hosts: &[String], port: u16) -> Vec<String> {
    let mut h: Vec<&String> = hosts.iter().filter(|h| !matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1")).collect();
    h.sort_by_key(|h| h.parse::<std::net::IpAddr>().is_ok());
    h.into_iter().map(|h| format!("https://{h}:{port}")).collect()
}

/// The reverse proxy's addresses: names only, its public certificate has no IP address (an isolated PC,
/// which cannot look names up, remembers the address: provigil-proto dial.rs).
fn proxy_urls(hosts: &[String], port: u16) -> Vec<String> {
    let names: Vec<String> = hosts.iter().filter(|h| !h.is_empty() && h.parse::<std::net::IpAddr>().is_err()).cloned().collect();
    own_urls(&names, port)
}

/// An agent's group settings: its groups' agent.conf, and its tenant's endpoint policy rules.
fn settings(gw: &Gw, tenant: &str, name: &str, groups: &str, os_type: &str) -> Value {
    let mut v = agent_config::for_agent(&gw.s.home, tenant, name, groups);
    let (siem, edr) = gw.cache.modules_of(tenant);
    let rules = if edr { gw.cache.policies_for(tenant, groups, os_type) } else { Vec::new() };
    if !rules.is_empty() {
        v["config"]["endpoint_policies"] = Value::Array(rules);
    }
    // the agent turns off the parts of an unlicensed module (provigil-agent config.rs apply_modules);
    // with both, the SIEM takes PCs' logs through collectors, so a PC's agent sends only EDR's
    // (specs/provigil-collector-ova.md 0b; a collector keeps its own)
    v["config"]["modules"] = if siem && edr { json!({ "siem": true, "edr": true, "pc_logs": false }) } else { json!({ "siem": siem, "edr": edr }) };
    // every name and address this gateway answers at: agents add them to their managers, so they
    // follow the server when its address changes (the agent keeps the last answer on disk)
    // (provigil-agent only: siem-agent-linux would use a `manager_urls` list instead of its own
    // address, dropping a name the gateway does not know, such as an alias or a load balancer)
    v["config"]["manager_fallbacks"] = json!(match gw.s.public_port {
        Some(p) => proxy_urls(&gw.s.public_hosts, p),
        None => own_urls(&fallback_hosts(&gw.s.public_hosts, reachable_hosts), gw.s.tls_port),
    });
    v["version"] = Value::String(agent_config::version_of(&v["config"]));
    // after the version: a new list is not a change of the group's settings
    if os_type.eq_ignore_ascii_case("linux") {
        if let Some(rules) = v["config"]["endpoint_policies"].as_array_mut().filter(|r| r.iter().any(|r| r["kind"] == "bad_sites")) {
            match std::fs::read_to_string(gw.s.home.join("etc/shared/default").join(published::BAD_SITES_FILE)) {
                Ok(list) => provigil_agent_server::endpoint_policy::bad_sites_for_linux(rules, &list),
                Err(e) => tracing::warn!("known bad websites for Linux agents not read: {e}"),
            }
        }
    }
    v
}

/// Whether an event comes from a part of a licensed module. Without EDR: file integrity,
/// registry, inventory, configuration assessment, rootcheck, osquery and response logs; without
/// SIEM: log files, commands and the event channels EDR does not read. An agent that predates
/// the module switch (or ignores it) is held to the licence here.
fn licensed_event(i: &Value, siem: bool, edr: bool) -> bool {
    const EDR_KINDS: [&str; 11] = ["fim", "fim_state", "registry", "rootcheck", "rootcheck_alert", "sca", "system_inventory", "system_inventory_delta", "inventory_delta", "osquery", "ar_log"];
    match kind_of(i) {
        Some(k) if EDR_KINDS.contains(&k) => edr,
        Some("logfile" | "command" | FORWARDED_WINDOWS | FORWARDED_SYSLOG) => siem,
        Some("windows_eventchannel" | "windows_event") if !siem => {
            let ch = i["channel"].as_str().unwrap_or_default();
            edr && ["Security", "Microsoft-Windows-Sysmon/Operational"].iter().any(|c| c.eq_ignore_ascii_case(ch))
        }
        _ => true,
    }
}

/// The YARA rule file.
pub async fn yara(gw: &Gw) -> Result<Vec<u8>, Refuse> {
    tokio::fs::read(gw.s.home.join("etc/shared/default/siem-yara.rules")).await.map_err(|_| Refuse(404, "no_rules"))
}

/// The published file for a download by name; the agent program's version checked when `asked`.
pub async fn package_file(gw: &Gw, name: &str, asked: &str) -> Result<PathBuf, Refuse> {
    if name == published::BAD_SITES_FILE {
        let list = gw.s.home.join("etc/shared/default").join(name);
        return if list.is_file() { Ok(list) } else { Err(Refuse(404, "no_list")) };
    }
    let dist = gw.s.dist.clone();
    let path = published::windows_agent_file(&dist, name).ok_or(Refuse(404, "not_published"))?;
    if name == published::AGENT_EXE && !asked.is_empty() {
        let found = tokio::task::spawn_blocking(move || published::published_version(&dist)).await.ok().flatten().unwrap_or_default();
        if found != asked {
            return Err(Refuse(412, "version"));
        }
    }
    Ok(path)
}

/// Commands of the legacy route: taken like a keepalive's.
pub fn legacy_commands(gw: &Gw, a: &Authed) -> Vec<Value> {
    gw.queue.take(&a.id).iter().filter_map(|c| serde_json::from_str(c).ok()).collect()
}

/// What the gateway queues itself lives a day, like the console's.
pub fn push_full_send(gw: &Gw, tenant: &str, agent: &str, command: &Value) {
    gw.stats.c.full_sends_asked.fetch_add(1, Relaxed);
    gw.queue.push(agent, tenant, "gateway", command, cmd::DEFAULT_TTL_MS);
}

#[cfg(test)]
mod ruleset_text_tests {
    #[test]
    fn provigil_texts_reach_the_ruleset_in_its_form() {
        assert_eq!(super::ruleset_text("provigil: output: 'df -P': /dev/sda1 100%"), "ossec: output: 'df -P': /dev/sda1 100%");
        assert_eq!(super::ruleset_text("provigil: Agent buffer: 'full'."), "wazuh: Agent buffer: 'full'.");
        assert_eq!(super::ruleset_text("sshd[1]: Failed password"), "sshd[1]: Failed password");
    }

    #[test]
    fn oversized_event_values_are_cut() {
        use super::{fit_event_values, EVENT_VALUE_MAX};
        let small = r#"{"Message":"m","Event":"<Event><Data Name='a'>x</Data></Event>"}"#;
        assert_eq!(fit_event_values(small), small);
        let long = format!("{}&amp;{}", "A".repeat(EVENT_VALUE_MAX - 3), "B".repeat(10_000));
        let xml = format!("<Event><System><EventID>1</EventID></System><EventData><Data Name='CommandLine'>{long}</Data><Data Name='User'>u</Data></EventData></Event>");
        let payload = serde_json::json!({ "Message": "Process Create", "Event": xml }).to_string();
        let out = fit_event_values(&payload);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(out.starts_with(r#"{"Message":"Process Create","Event":"#));
        let ev = v["Event"].as_str().unwrap();
        // cut before the entity, marked, the rest of the event intact
        assert!(ev.contains(&format!("{}...(truncated)</Data>", "A".repeat(EVENT_VALUE_MAX - 3))));
        assert!(ev.ends_with("<Data Name='User'>u</Data></EventData></Event>"));
        assert!(ev.split(['>', '<']).all(|t| t.len() <= EVENT_VALUE_MAX + 20));
    }
}

#[cfg(test)]
mod licence_tests {
    use super::{fallback_hosts, licensed_event, own_urls, proxy_urls};
    use serde_json::json;

    #[test]
    fn a_cloud_gateway_sends_only_its_declared_names() {
        let all = |_: &[String]| vec!["10.0.0.5".to_string(), "ip-10-0-0-5".to_string()];
        assert_eq!(fallback_hosts(&["pv.example.com".into(), " ".into()], all), ["pv.example.com"]);
        assert_eq!(fallback_hosts(&[], all), ["10.0.0.5", "ip-10-0-0-5"]);
    }

    #[test]
    fn proxy_urls_are_names_only() {
        assert_eq!(proxy_urls(&["203.0.113.9".into(), "soc.example.com".into(), "".into()], 443), ["https://soc.example.com:443"]);
    }

    #[test]
    fn own_urls_names_first_no_loopback() {
        let h: Vec<String> = ["10.0.0.5", "127.0.0.1", "localhost", "pv.corp.local", "pvsrv", "pvsrv.local"].map(String::from).to_vec();
        assert_eq!(own_urls(&h, 8443), ["https://pv.corp.local:8443", "https://pvsrv:8443", "https://pvsrv.local:8443", "https://10.0.0.5:8443"]);
    }

    #[test]
    fn data_of_unlicensed_modules_is_dropped() {
        let fim = json!({ "event_type": "fim" });
        let inv = json!({ "event_type": "system_inventory" });
        let app = json!({ "event_type": "windows_eventchannel", "channel": "Application" });
        let sysmon = json!({ "event_type": "windows_eventchannel", "channel": "Microsoft-Windows-Sysmon/Operational" });
        let log = json!({ "event_type": "logfile" });
        let status = json!({ "event_type": "agent_status" });
        // SIEM only: logs yes, EDR parts no
        assert!(licensed_event(&app, true, false) && licensed_event(&log, true, false));
        assert!(!licensed_event(&fim, true, false) && !licensed_event(&inv, true, false));
        // EDR only: its parts and channels yes, other logs no
        assert!(licensed_event(&fim, false, true) && licensed_event(&sysmon, false, true));
        assert!(!licensed_event(&app, false, true) && !licensed_event(&log, false, true));
        assert!(licensed_event(&status, false, true), "the agent's own status always");
        // a collector's logs from other computers are SIEM
        let fwd = json!({ "event_type": "forwarded_windows" });
        assert!(licensed_event(&fwd, true, false) && !licensed_event(&fwd, false, true));
    }
}
